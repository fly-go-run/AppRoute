// Adapt a framed, full-duplex session to the byte stream used by TCP and
// packet-over-stream clients. Dropping a flow also cancels its network task.
use crate::secure::Stream;
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

// WebSocket Close and AnyTLS FIN end the entire stream. When a local TCP
// writer shuts down, let the peer finish its response. The outer relay
// enforces its idle drain deadline and dropping the adapter cancels the task.
pub async fn drain_response(
    upload: impl Future<Output = io::Result<()>>,
    download: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    tokio::pin!(download);
    tokio::select! {
        result = upload => { result?; download.await }
        result = &mut download => result,
    }
}

struct Adapter {
    local: DuplexStream,
    task: Option<tokio::task::JoinHandle<io::Result<()>>>,
}

pub fn adapt<F>(run: impl FnOnce(DuplexStream) -> F) -> Stream
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let (local, peer) = tokio::io::duplex(16384);
    let task = tokio::spawn(run(peer));
    Box::new(Adapter {
        local,
        task: Some(task),
    })
}

impl Drop for Adapter {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl AsyncRead for Adapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = b.remaining();
        if before == 0 {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(Pin::new(&mut self.local).poll_read(cx, b))?;
        if before == b.remaining() {
            // Drain valid bytes first, then expose a framing error rather
            // than treating a truncated response as a successful EOF.
            if let Some(task) = self.task.as_mut() {
                let result = std::task::ready!(Pin::new(task).poll(cx));
                self.task = None;
                return Poll::Ready(
                    result.unwrap_or_else(|_| Err(io::ErrorKind::ConnectionAborted.into())),
                );
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Adapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.local).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.local).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.local).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn deliver_buffered_bytes_before_transport_error() {
        let mut s = adapt(|mut pipe| async move {
            pipe.write_all(b"ok").await?;
            Err(io::ErrorKind::InvalidData.into())
        });
        let mut buf = Vec::new();
        assert_eq!(
            s.read_to_end(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(buf, b"ok");
        assert_eq!(s.read(&mut [0]).await.unwrap(), 0);
    }
    #[tokio::test]
    async fn dropping_stream_cancels_blocked_worker() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let s = adapt(|_pipe| async move {
            let _owned = tx;
            std::future::pending().await
        });
        drop(s);
        assert!(tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .unwrap()
            .is_err());
    }
}
