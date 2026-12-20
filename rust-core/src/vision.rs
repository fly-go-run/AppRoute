// Vision wraps the first records inside VLESS. During the transition the
// outer TLS engine must not prefetch any of the following inner TLS records.
use crate::{secure, transport};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    io::{self, ErrorKind, Read},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::{client::TlsStream, rustls::ProtocolVersion};

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}
pub const FLOW: &str = "xtls-rprx-vision";

// Restrict each read to the current TLS record. A split header can require
// several reads. No reliance on the private layout of rustls buffers.
pub struct Records<S> {
    socket: S,
    header: [u8; 5],
    filled: usize,
    left: usize,
}
impl<S> Records<S> {
    pub fn new(socket: S) -> Self {
        Self {
            socket,
            header: [0; 5],
            filled: 0,
            left: 0,
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for Records<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        let limit = if s.left > 0 { s.left } else { 5 - s.filled };
        let n = buf.remaining().min(limit);
        if n == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(n));
        std::task::ready!(Pin::new(&mut s.socket).poll_read(cx, &mut part))?;
        let size = part.filled().len();
        if s.left > 0 {
            s.left -= size;
        } else {
            s.header[s.filled..s.filled + size].copy_from_slice(part.filled());
            s.filled += size;
            if s.filled == 5 {
                s.left = usize::from(u16::from_be_bytes([s.header[3], s.header[4]]));
                s.filled = 0;
            }
        }
        buf.advance(size);
        Poll::Ready(Ok(()))
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Records<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct Direction {
    read_raw: AtomicBool,
    write_raw: AtomicBool,
    client_hello: AtomicBool,
    tls13: AtomicBool,
}
struct Switch {
    io: TlsStream<Records<secure::Stream>>,
    state: Arc<Direction>,
}
impl AsyncRead for Switch {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.state.read_raw.load(Ordering::Acquire) {
            return Pin::new(&mut self.io).poll_read(cx, buf);
        }
        let (records, session) = self.io.get_mut();
        // Decrypted bytes in the final outer record precede any raw bytes.
        match session.reader().read(buf.initialize_unfilled()) {
            Ok(n) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                Pin::new(&mut records.socket).poll_read(cx, buf)
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}
impl Switch {
    fn writer(&mut self) -> Pin<&mut (dyn AsyncWrite + Unpin)> {
        if self.state.write_raw.load(Ordering::Acquire) {
            Pin::new(&mut self.io.get_mut().0.socket)
        } else {
            Pin::new(&mut self.io)
        }
    }
}
impl AsyncWrite for Switch {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writer().poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer().poll_shutdown(cx)
    }
}

// Only a TLS 1.3 ServerHello with a supported AEAD allows direct copying.
// The surrounding stream still carries TLS ciphertext in that mode.
fn tls13(data: &[u8]) -> Option<bool> {
    if data.len() < 5 {
        return None;
    }
    if data[..3] != [22, 3, 3] {
        return Some(false);
    }
    let size = usize::from(u16::from_be_bytes([data[3], data[4]])) + 5;
    if data.len() < size {
        return None;
    }
    let record = &data[..size];
    if size < 49 || record[5] != 2 || record[43] > 32 {
        return Some(false);
    }
    let pos = 44 + usize::from(record[43]);
    if pos + 5 > size || record[pos] != 0x13 || !(1..=4).contains(&record[pos + 1]) {
        return Some(false);
    }
    let mut extensions = &record[pos + 5..];
    while extensions.len() >= 4 {
        let n = usize::from(u16::from_be_bytes([extensions[2], extensions[3]]));
        if extensions.len() < 4 + n {
            return Some(false);
        }
        if extensions[..2] == [0, 43] {
            return Some(extensions[4..4 + n] == [3, 4]);
        }
        extensions = &extensions[4 + n..];
    }
    Some(false)
}

async fn upload(
    mut input: impl AsyncRead + Unpin,
    mut out: impl AsyncWrite + Unpin,
    request: Vec<u8>,
    id: [u8; 16],
    state: &Direction,
) -> io::Result<()> {
    let mut chunk = vec![0; 7900];
    let mut frame = Vec::with_capacity(8192);
    let mut sent = false;
    for turn in 0..8 {
        // Match the mobile Go client: send the VLESS request and the first
        // Vision frame together. Bound the wait for server-first protocols.
        let n = if turn == 0 {
            match tokio::time::timeout(
                std::time::Duration::from_millis(500),
                input.read(&mut chunk),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) => {
                    sent = true;
                    out.write_all(&request).await?;
                    out.flush().await?;
                    input.read(&mut chunk).await?
                }
            }
        } else {
            input.read(&mut chunk).await?
        };
        if n == 0 {
            return out.shutdown().await;
        }
        let payload = &chunk[..n];
        if turn == 0 {
            state.client_hello.store(
                n >= 6 && payload.starts_with(&[22, 3]) && payload[5] == 1,
                Ordering::Release,
            );
        }
        let encrypted = state.client_hello.load(Ordering::Acquire);
        // A TLS 1.3 client may send the compatibility ChangeCipherSpec
        // and the encrypted Finished in a single write.
        let encrypted_record = payload
            .strip_prefix(&[20, 3, 3, 0, 1, 1])
            .unwrap_or(payload)
            .starts_with(&[23, 3, 3]);
        let command = if encrypted && encrypted_record && state.tls13.load(Ordering::Acquire) {
            2
        } else if !encrypted || turn == 7 || encrypted_record {
            1
        } else {
            0
        };
        let mut random = [0; 2];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| invalid())?;
        let padding = if encrypted && n < 900 {
            900 - n + usize::from(random[0])
        } else {
            usize::from(random[1]) % 128
        };
        frame.clear();
        if turn == 0 {
            if !sent {
                frame.extend_from_slice(&request);
            }
            frame.extend(id);
        }
        frame.push(command);
        frame.extend((n as u16).to_be_bytes());
        frame.extend((padding as u16).to_be_bytes());
        frame.extend(payload);
        frame.resize(frame.len() + padding, 0);
        out.write_all(&frame).await?;
        out.flush().await?;
        if command != 0 {
            state.write_raw.store(command == 2, Ordering::Release);
            break;
        }
    }
    tokio::io::copy(&mut input, &mut out).await?;
    out.shutdown().await
}

async fn download(
    mut reader: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    id: [u8; 16],
    state: &Direction,
) -> io::Result<()> {
    secure::reply(&mut reader).await?;
    let mut prefix = [0; 16];
    reader.read_exact(&mut prefix).await?;
    if prefix != id {
        return Err(invalid());
    }
    let mut content = Vec::new();
    let mut hello = Some(Vec::new());
    loop {
        let cmd = reader.read_u8().await?;
        let size = usize::from(reader.read_u16().await?);
        let pad = usize::from(reader.read_u16().await?);
        if size + pad > 32768 || cmd > 2 {
            return Err(invalid());
        }
        content.resize(size + pad, 0);
        reader.read_exact(&mut content).await?;
        if let Some(part) = &mut hello {
            part.extend(&content[..size]);
            if let Some(tls) = tls13(part) {
                state.tls13.store(tls, Ordering::Release);
                hello = None;
            }
        }
        output.write_all(&content[..size]).await?;
        if cmd != 0 {
            if cmd == 2 {
                if !state.client_hello.load(Ordering::Acquire)
                    || !state.tls13.load(Ordering::Acquire)
                {
                    return Err(invalid());
                }
                state.read_raw.store(true, Ordering::Release);
            }
            break;
        }
    }
    tokio::io::copy(&mut reader, &mut output).await?;
    output.shutdown().await
}

pub async fn open(
    io: TlsStream<Records<secure::Stream>>,
    request: Vec<u8>,
    id: [u8; 16],
) -> io::Result<secure::Stream> {
    if io.get_ref().1.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(invalid());
    }
    let state = Arc::new(Direction::default());
    let switch = Switch {
        io,
        state: state.clone(),
    };
    Ok(transport::adapt(move |local| async move {
        let (input, output) = tokio::io::split(local);
        let (rx, tx) = tokio::io::split(switch);
        let send = upload(input, tx, request, id, &state);
        let recv = download(rx, output, id, &state);
        tokio::pin!(recv);
        tokio::select! {r=send=>{r?;recv.await},r=&mut recv=>r}
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn record_reads_leave_following_ciphertext_untouched() {
        let mut source = Records::new(&b"\x17\x03\x03\x00\x03abcdef"[..]);
        let mut buf = [0; 32];
        assert_eq!(source.read(&mut buf[..2]).await.unwrap(), 2);
        assert_eq!(source.read(&mut buf).await.unwrap(), 3);
        assert_eq!(source.read(&mut buf).await.unwrap(), 3);
        assert_eq!(&buf[..3], b"abc");
        assert_eq!(source.socket, b"def");
    }

    #[tokio::test]
    async fn compatibility_record_and_encrypted_finished_share_one_write() {
        let (mut sender, source) = tokio::io::duplex(64);
        let (output, mut receiver) = tokio::io::duplex(4096);
        let state = Direction::default();
        let drive = async {
            sender.write_all(&[22, 3, 1, 0, 1, 1]).await.unwrap();
            let mut buf = [0; 2048];
            let n = receiver.read(&mut buf).await.unwrap();
            assert!(n > 24);
            assert_eq!(&buf[..3], &[1, 2, 3]);
            assert_eq!(buf[19], 0);
            state.tls13.store(true, Ordering::Release);
            sender
                .write_all(&[20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 1, 0])
                .await
                .unwrap();
            sender.shutdown().await.unwrap();
            assert_eq!(receiver.read_u8().await.unwrap(), 2);
        };
        let (result, ()) = tokio::join!(
            upload(source, output, vec![1, 2, 3], [0; 16], &state),
            drive
        );
        result.unwrap();
        assert!(state.write_raw.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn no_direct_switch_without_tls13() {
        let mut bytes = vec![0; 18];
        bytes.extend([2, 0, 1, 0, 0, b'a']);
        let state = Direction::default();
        assert!(
            download(bytes.as_slice(), tokio::io::sink(), [0; 16], &state)
                .await
                .is_err()
        );
        assert!(!state.read_raw.load(Ordering::Acquire));
    }
}
