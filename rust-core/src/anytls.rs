// One authenticated AnyTLS v2 session per TCP flow or connected UoT route.
// No cross-flow reuse. Control frames never become application bytes.
mod padding;
use crate::{secure::Stream, transport, wire};
use sha2::{Digest, Sha256};
use std::io::{self, ErrorKind};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

const WASTE: u8 = 0;
const SYN: u8 = 1;
const DATA: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const PADDING: u8 = 6;
const ACK: u8 = 7;
const PING: u8 = 8;
const PONG: u8 = 9;
const SERVER_SETTINGS: u8 = 10;
const ID: u32 = 1;
const MAGIC: &str = "sp.v2.udp-over-tcp.arpa";

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}

fn frame(buf: &mut Vec<u8>, command: u8, id: u32, body: &[u8]) -> io::Result<()> {
    let len = u16::try_from(body.len()).map_err(|_| invalid())?;
    buf.push(command);
    buf.extend(id.to_be_bytes());
    buf.extend(len.to_be_bytes());
    buf.extend(body);
    Ok(())
}

async fn read(input: &mut (impl AsyncRead + Unpin), body: &mut Vec<u8>) -> io::Result<(u8, u32)> {
    let command = input.read_u8().await?;
    let id = input.read_u32().await?;
    let len = usize::from(input.read_u16().await?);
    if command != DATA && command != WASTE && len > 8192 {
        return Err(invalid());
    }
    body.resize(len, 0);
    input.read_exact(body).await?;
    Ok((command, id))
}

async fn pong(output: &mut (impl AsyncWrite + Unpin), id: u32) -> io::Result<()> {
    let mut buf = Vec::with_capacity(7);
    frame(&mut buf, PONG, id, &[])?;
    output.write_all(&buf).await?;
    output.flush().await
}

async fn wait_ack(
    stream: &mut Stream,
    policies: &padding::Policies,
    body: &mut Vec<u8>,
) -> io::Result<()> {
    for _ in 0..32 {
        match read(stream, body).await? {
            (ACK, ID) if body.is_empty() => return Ok(()),
            (ACK, ID) | (FIN, ID) | (ALERT, _) => return Err(ErrorKind::ConnectionRefused.into()),
            (PING, id) => pong(stream, id).await?,
            (PADDING, _) => policies.update(body)?,
            (WASTE | SERVER_SETTINGS | PONG, _) => {}
            _ => return Err(invalid()),
        }
    }
    Err(invalid())
}

pub struct Client {
    password: [u8; 32],
    schemes: padding::Policies,
}

impl Client {
    pub fn new(password: &str) -> Self {
        Self {
            schemes: padding::Policies::new(),
            password: Sha256::digest(password.as_bytes()).into(),
        }
    }

    pub async fn open(
        &self,
        mut stream: Stream,
        host: &str,
        port: u16,
        udp: bool,
    ) -> io::Result<Stream> {
        let policies = self.schemes.clone();
        let scheme = policies.current()?;
        let auth_len = scheme.auth_len()?;
        let mut auth = vec![0; 34 + auth_len];
        auth[..32].copy_from_slice(&self.password);
        auth[32..34].copy_from_slice(&(auth_len as u16).to_be_bytes());
        stream.write_all(&auth).await?;
        stream.flush().await?;

        let mut opening = Vec::with_capacity(384);
        let settings = format!("v=2\nclient=AppRoute/1\npadding-md5={}", scheme.digest);
        frame(&mut opening, SETTINGS, 0, settings.as_bytes())?;
        frame(&mut opening, SYN, ID, &[])?;
        let mut target = if udp {
            wire::encode(MAGIC, 0)
        } else {
            wire::encode(host, port)
        };
        if udp {
            // UoT v2 connected mode. Each subsequent packet only carries its
            // length. The surrounding UDP router already isolates destinations.
            target.push(1);
            target.extend(wire::encode(host, port));
        }
        frame(&mut opening, DATA, ID, &target)?;
        scheme.send(&mut stream, 1, &opening).await?;
        let mut body = Vec::new();
        // SOCKS CONNECT must still surface TCP refusal before returning.
        if !udp {
            wait_ack(&mut stream, &policies, &mut body).await?;
        }

        Ok(transport::adapt(move |local| async move {
            let (mut from_local, mut to_local) = tokio::io::split(local);
            let mut index = 2usize;
            let mut chunk = vec![0; 16384 + 7];
            chunk[0] = DATA;
            chunk[1..5].copy_from_slice(&ID.to_be_bytes());
            if udp {
                // Some UoT servers only ACK after receiving the first datagram.
                // Send exactly that length-prefixed packet, then gate both
                // directions on the same bounded ACK validation as TCP.
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    let size = from_local.read_u16().await?;
                    chunk[7..9].copy_from_slice(&size.to_be_bytes());
                    let mut remaining = usize::from(size) + 2;
                    let mut offset = 9;
                    while remaining > 0 {
                        let n = remaining.min(chunk.len() - 7);
                        from_local.read_exact(&mut chunk[offset..7 + n]).await?;
                        chunk[5..7].copy_from_slice(&(n as u16).to_be_bytes());
                        scheme.send(&mut stream, index, &chunk[..7 + n]).await?;
                        index += 1;
                        remaining -= n;
                        offset = 7;
                    }
                    wait_ack(&mut stream, &policies, &mut body).await
                })
                .await??;
            }
            let (mut reader, writer) = tokio::io::split(stream);
            let writer = Mutex::new(writer);
            let send = async {
                loop {
                    let n = from_local.read(&mut chunk[7..]).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    chunk[5..7].copy_from_slice(&(n as u16).to_be_bytes());
                    let mut out = writer.lock().await;
                    scheme.send(&mut *out, index, &chunk[..n + 7]).await?;
                    index = index.saturating_add(1);
                }
            };
            let receive = async {
                loop {
                    match read(&mut reader, &mut body).await? {
                        (DATA, ID) => to_local.write_all(&body).await?,
                        (FIN, ID) => return Ok(()),
                        (PING, id) => pong(&mut *writer.lock().await, id).await?,
                        (PADDING, _) => policies.update(&body)?,
                        (WASTE | PONG | SERVER_SETTINGS, _) => {}
                        _ => return Err(invalid()),
                    }
                }
            };
            transport::drain_response(send, receive).await
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_half_close_keeps_response_and_control_frames_alive() -> io::Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let client = Client::new("test");
            client.schemes.update(b"stop=0")?;
            let (wire, mut server) = tokio::io::duplex(65536);
            let mut ack = Vec::new();
            frame(&mut ack, ACK, ID, &[])?;
            server.write_all(&ack).await?;
            let mut local = client
                .open(Box::new(wire), "example.test", 443, false)
                .await?;
            local.write_all(b"request").await?;
            local.shutdown().await?;
            server.read_exact(&mut [0; 34]).await?;
            let mut body = Vec::new();
            for expected in [(SETTINGS, 0), (SYN, ID), (DATA, ID), (DATA, ID)] {
                assert_eq!(read(&mut server, &mut body).await?, expected);
            }
            assert_eq!(body, b"request");
            let mut reply = Vec::new();
            frame(&mut reply, PING, 7, &[])?;
            server.write_all(&reply).await?;
            assert_eq!(read(&mut server, &mut body).await?, (PONG, 7));
            reply.clear();
            frame(&mut reply, DATA, ID, b"response")?;
            frame(&mut reply, FIN, ID, &[])?;
            server.write_all(&reply).await?;
            let mut bytes = Vec::new();
            local.read_to_end(&mut bytes).await?;
            assert_eq!(bytes, b"response");
            Ok(())
        })
        .await?
    }

    // Disable padding so the test server can inspect the exact frame order.
    async fn uot_pair() -> io::Result<(Stream, tokio::io::DuplexStream)> {
        let client = Client::new("test");
        client.schemes.update(b"stop=0")?;
        let (wire, mut server) = tokio::io::duplex(65536);
        let local = client
            .open(Box::new(wire), "example.org", 1234, true)
            .await?;
        server.read_exact(&mut [0; 34]).await?;
        let mut body = Vec::new();
        for expected in [(SETTINGS, 0), (SYN, ID), (DATA, ID)] {
            assert_eq!(read(&mut server, &mut body).await?, expected);
        }
        let mut target = wire::encode(MAGIC, 0);
        target.push(1);
        target.extend(wire::encode("example.org", 1234));
        assert_eq!(body, target);
        Ok((local, server))
    }

    #[tokio::test]
    async fn uot_first_packet_before_ack_then_resume() -> io::Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (mut local, mut server) = uot_pair().await?;
            let mut sent = 17000u16.to_be_bytes().to_vec();
            sent.resize(17002, 42);
            local.write_all(&sent).await?;
            local.write_all(b"\0\x01b").await?;
            let mut body = Vec::new();
            for part in sent.chunks(16384) {
                assert_eq!(read(&mut server, &mut body).await?, (DATA, ID));
                assert_eq!(body, part);
            }
            // The pending second datagram must stay queued through a PING.
            let mut response = Vec::new();
            frame(&mut response, PING, 9, &[])?;
            server.write_all(&response).await?;
            assert_eq!(read(&mut server, &mut body).await?, (PONG, 9));
            response.clear();
            frame(&mut response, ACK, ID, &[])?;
            frame(&mut response, DATA, ID, b"\0\x01a")?;
            server.write_all(&response).await?;
            assert_eq!(read(&mut server, &mut body).await?, (DATA, ID));
            assert_eq!(body, b"\0\x01b");
            let mut reply = [0; 3];
            local.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"\0\x01a");
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn uot_denied_or_unacknowledged_data_never_reaches_caller() -> io::Result<()> {
        for (command, expected) in [
            (ACK, ErrorKind::ConnectionRefused),
            (DATA, ErrorKind::InvalidData),
        ] {
            let (mut local, mut server) = uot_pair().await?;
            let mut response = Vec::new();
            frame(&mut response, command, ID, b"denied")?;
            server.write_all(&response).await?;
            local.write_all(b"\0\0").await?;
            assert_eq!(local.read_u8().await.unwrap_err().kind(), expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn frame_sizes_and_truncation() {
        let mut data = vec![];
        assert!(frame(&mut data, DATA, ID, &vec![0; 65536]).is_err());
        frame(&mut data, DATA, ID, b"test").unwrap();
        assert_eq!(&data[..7], &[2, 0, 0, 0, 1, 0, 4]);
        let mut out = Vec::new();
        assert!(read(&mut &data[..10], &mut out).await.is_err());
        assert_eq!(read(&mut &data[..], &mut out).await.unwrap(), (DATA, ID));
        assert_eq!(out, b"test");
    }
}
