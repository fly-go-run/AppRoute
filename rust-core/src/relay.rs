// Keep a buffer per worker, not two per idle TCP flow. A blocked write owns
// its buffer until it drains. Pending reads leave it available to other tasks.
use std::{
    cell::{Cell, RefCell},
    future::{poll_fn, Future},
    io,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::timeout,
};

// A stalled tunnel write holds this whole allocation: `Budget`'s
// relay_chunk_bytes, which keeps room for an incomplete maximum-size
// Shadowsocks payload and its authentication tag. A core's workers take
// their instance's value (`set_chunk`); other threads the target default.
thread_local! {
    static BUFFER:RefCell<Vec<u8>>=const {RefCell::new(Vec::new())};
    static CHUNK:Cell<usize>=const {
        Cell::new(crate::platform::Platform::current().budget.relay_chunk_bytes)
    };
}

pub(crate) fn set_chunk(bytes: usize) {
    CHUNK.set(bytes);
    BUFFER.take();
}

fn chunk_size() -> usize {
    CHUNK.get()
}

pub fn recycle(mut buf: Vec<u8>) {
    buf.truncate(chunk_size());
    BUFFER.set(buf);
}

pub async fn chunk(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<(Vec<u8>, usize)> {
    read_after(reader, &[]).await
}

pub async fn read_after(
    reader: &mut (impl AsyncRead + Unpin),
    tail: &[u8],
) -> io::Result<(Vec<u8>, usize)> {
    poll_fn(|cx| {
        BUFFER.with_borrow_mut(|buf| {
            if buf.is_empty() {
                buf.resize(chunk_size(), 0)
            }
            let mut b = ReadBuf::new(&mut buf[tail.len()..]);
            std::task::ready!(Pin::new(&mut *reader).poll_read(cx, &mut b))?;
            let n = b.filled().len();
            buf[..tail.len()].copy_from_slice(tail);
            Poll::Ready(Ok::<_, io::Error>((std::mem::take(buf), n)))
        })
    })
    .await
}

async fn pump<const BUFFERED: bool>(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    active: &AtomicBool,
) -> io::Result<()> {
    loop {
        let (buf, n) = chunk(&mut reader).await?;
        let result = writer.write_all(&buf[..n]).await;
        recycle(buf);
        result?;
        if n == 0 {
            return writer.shutdown().await;
        }
        // A TLS write may have accepted plaintext while ciphertext is still
        // blocked on the socket. The read half does not drive pending writes.
        if BUFFERED {
            writer.flush().await?;
        }
        active.store(true, Ordering::Relaxed);
    }
}

// A peer which never sends its FIN must not hold a slot forever. Check for
// progress only after half-close, keeping timers off the common path.
async fn drain(
    mut remaining: Pin<&mut impl Future<Output = io::Result<()>>>,
    active: &AtomicBool,
) -> io::Result<()> {
    loop {
        active.store(false, Ordering::Relaxed);
        if let Ok(result) = timeout(Duration::from_secs(30), remaining.as_mut()).await {
            return result;
        }
        if !active.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
}

pub async fn relay(
    (app_read, mut app_write): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    link: crate::wire::Link,
    up: Vec<u8>,
) -> io::Result<()> {
    let active = AtomicBool::new(false);
    let (mut remote, down, ss) = match link {
        crate::wire::Link::Secure(stream, vless) => {
            let (mut reader, mut writer) = tokio::io::split(stream);
            if !up.is_empty() {
                timeout(Duration::from_secs(10), async {
                    writer.write_all(&up).await?;
                    writer.flush().await
                })
                .await??;
            }
            drop(up);
            return both(
                pump::<true>(app_read, writer, &active),
                async {
                    if vless {
                        crate::secure::reply(&mut reader).await?
                    }
                    pump::<false>(reader, app_write, &active).await
                },
                &active,
            )
            .await;
        }
        crate::wire::Link::Plain { socket, early, ss } => (socket, early, ss),
    };
    if let Some((keys, address)) = ss {
        let (r, w) = remote.split();
        return both(
            crate::ss::send(app_read, w, &keys, address, up, &active),
            crate::ss::receive(r, app_write, &keys, &active),
            &active,
        )
        .await;
    }
    if !up.is_empty() || !down.is_empty() {
        timeout(Duration::from_secs(10), async {
            tokio::try_join!(remote.write_all(&up), app_write.write_all(&down))
        })
        .await??;
    }
    drop((up, down));
    let (remote_read, remote_write) = remote.split();

    let uplink = pump::<false>(app_read, remote_write, &active);
    let downlink = pump::<false>(remote_read, app_write, &active);
    both(uplink, downlink, &active).await
}

async fn both(
    uplink: impl Future<Output = io::Result<()>>,
    downlink: impl Future<Output = io::Result<()>>,
    active: &AtomicBool,
) -> io::Result<()> {
    tokio::pin!(uplink, downlink);
    tokio::select! {
        result=&mut uplink=>{result?;drain(downlink,active).await}
        result=&mut downlink=>{result?;drain(uplink,active).await}
    }
}

// Bound the lifetime of an internal DNS or health-check stream to its caller.
pub struct RelayTask(tokio::task::JoinHandle<()>);
impl Drop for RelayTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub fn local_stream(remote: crate::wire::Link) -> (tokio::io::DuplexStream, RelayTask) {
    let (client, server) = tokio::io::duplex(16384);
    let worker = tokio::spawn(async move {
        let _ = relay(tokio::io::split(server), remote, Vec::new()).await;
    });
    (client, RelayTask(worker))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, BufWriter};

    #[test]
    fn a_worker_relays_with_its_instance_chunk() {
        use crate::platform::{Platform, Target};
        assert_eq!(chunk_size(), Platform::current().budget.relay_chunk_bytes);
        for target in Target::ALL {
            let want = Platform::for_target(target).budget.relay_chunk_bytes;
            let worker = crate::worker::Worker::start(want).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            worker.handle.spawn(async move {
                let (buf, _) = chunk(&mut &b"x"[..]).await.unwrap();
                tx.send((chunk_size(), buf.len())).unwrap();
            });
            assert_eq!(rx.recv().unwrap(), (want, want), "{target:?}");
        }
    }

    #[tokio::test]
    async fn split_records_and_backpressure_preserve_every_byte() {
        let tail = vec![9; 0x3fff + 15];
        let (buf, n) = read_after(&mut &b"ab"[..], &tail).await.unwrap();
        assert_eq!(n, 2);
        assert_eq!(&buf[..tail.len()], &tail);
        assert_eq!(&buf[tail.len()..tail.len() + 2], b"ab");
        recycle(buf);
        let data: Vec<u8> = (0..(3 * chunk_size() + 1)).map(|i| i as u8).collect();
        let (writer, mut reader) = duplex(997);
        let mut received = Vec::new();
        let active = AtomicBool::new(false);
        tokio::try_join!(
            pump::<false>(data.as_slice(), writer, &active),
            reader.read_to_end(&mut received)
        )
        .unwrap();
        assert_eq!(received, data);
    }

    #[tokio::test]
    async fn buffered_uplink_flushes_before_waiting_for_more_input() {
        let (mut app, local) = duplex(64);
        let (remote, mut server) = duplex(64);
        let link = crate::wire::Link::Secure(Box::new(BufWriter::new(remote)), false);
        let task = tokio::spawn(relay(tokio::io::split(local), link, b"first".to_vec()));
        timeout(Duration::from_secs(2), async {
            let mut chunk = [0; 5];
            server.read_exact(&mut chunk).await.unwrap();
            assert_eq!(&chunk, b"first");
            app.write_all(b"again").await.unwrap();
            server.read_exact(&mut chunk).await.unwrap();
            assert_eq!(&chunk, b"again");
            app.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
