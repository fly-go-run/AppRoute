use std::{
    io,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[derive(Default)]
pub struct Traffic {
    pub tcp_up: AtomicU64,
    pub tcp_down: AtomicU64,
    pub udp_up: AtomicU64,
    pub udp_down: AtomicU64,
}
#[derive(Default)]
pub struct Metrics {
    pub direct: Traffic,
    pub proxy: Traffic,
    pub active_tcp: AtomicU64,
    pub dns: AtomicU64,
    pub native_udp_reply_dropped: AtomicU64,
    pub native_direct_received: AtomicU64,
    pub native_direct_full: AtomicU64,
    pub native_direct_peak: AtomicU64,
    pub tun_dns_busy: AtomicU64,
    pub tun_udp_full: AtomicU64,
    pub tun_tcp_full: AtomicU64,
    pub tun_tcp_current: AtomicU64,
    pub tun_tcp_half_open: AtomicU64,
    pub tun_tcp_peak: AtomicU64,
    pub tun_tcp_evicted: AtomicU64,
    pub tun_tcp_half_full: AtomicU64,
    pub tun_udp_current: AtomicU64,
    pub tun_udp_peak: AtomicU64,
    pub tun_udp_ports: AtomicU64,
    pub tun_udp_port_full: AtomicU64,
    pub tun_udp_flow_full: AtomicU64,
    pub tun_udp_route_full: AtomicU64,
    pub tun_udp_evicted: AtomicU64,
    pub tun_udp_failed: AtomicU64,
    pub tun_udp_burst: AtomicU64,
    pub tun_udp_burst_peak: AtomicU64,
    pub tun_udp_send_full: AtomicU64,
    pub tun_udp_reply_full: AtomicU64,
    pub tun_fd_dropped: AtomicU64,
    pub tun_output_full: AtomicU64,
    pub tun_input_full: AtomicU64,
    pub tun_dns_current: AtomicU64,
    pub tun_pressure: AtomicU64,
    pub tun_pressure_drops: AtomicU64,
    pub rejected: AtomicU64,
}
impl Metrics {
    pub fn traffic(&self, direct: bool) -> &Traffic {
        if direct {
            &self.direct
        } else {
            &self.proxy
        }
    }
    /// Direct and proxy bytes, both directions, TCP and UDP.
    pub fn totals(&self) -> (u64, u64) {
        let sum = |t: &Traffic| {
            [&t.tcp_up, &t.tcp_down, &t.udp_up, &t.udp_down]
                .iter()
                .map(|v| v.load(Ordering::Relaxed))
                .sum::<u64>()
        };
        (sum(&self.direct), sum(&self.proxy))
    }
    pub fn snapshot(&self) -> serde_json::Value {
        let totals = |t: &Traffic| {
            [
                t.tcp_up.load(Ordering::Relaxed),
                t.tcp_down.load(Ordering::Relaxed),
                t.udp_up.load(Ordering::Relaxed),
                t.udp_down.load(Ordering::Relaxed),
            ]
        };
        let d = totals(&self.direct);
        let p = totals(&self.proxy);
        serde_json::json!({
            "tcpUploadBytes":d[0]+p[0],
            "tcpDownloadBytes":d[1]+p[1],
            "udpUploadBytes":d[2]+p[2],
            "udpDownloadBytes":d[3]+p[3],
            "directBytes":d.iter().sum::<u64>(),
            "proxyBytes":p.iter().sum::<u64>(),
            "dnsQueries":self.dns.load(Ordering::Relaxed),
            "nativeUdpReplyDropped":self.native_udp_reply_dropped.load(Ordering::Relaxed),
            "tunDnsBusy":self.tun_dns_busy.load(Ordering::Relaxed),
            "nativeDirectUdpReceived":self.native_direct_received.load(Ordering::Relaxed),
            "nativeDirectUdpQueueFull":self.native_direct_full.load(Ordering::Relaxed),
            "nativeDirectUdpPeak":self.native_direct_peak.load(Ordering::Relaxed),
            "tunUdpFull":self.tun_udp_full.load(Ordering::Relaxed),
            "tunTcpFull":self.tun_tcp_full.load(Ordering::Relaxed),
            "tunTcpCurrent":self.tun_tcp_current.load(Ordering::Relaxed),
            "tunTcpHalfOpen":self.tun_tcp_half_open.load(Ordering::Relaxed),
            "tunTcpPeak":self.tun_tcp_peak.load(Ordering::Relaxed),
            "tunTcpEvicted":self.tun_tcp_evicted.load(Ordering::Relaxed),
            "tunTcpHalfFull":self.tun_tcp_half_full.load(Ordering::Relaxed),
            "tunUdpCurrent":self.tun_udp_current.load(Ordering::Relaxed),
            "tunUdpPeak":self.tun_udp_peak.load(Ordering::Relaxed),
            "tunUdpPorts":self.tun_udp_ports.load(Ordering::Relaxed),
            "tunUdpPortFull":self.tun_udp_port_full.load(Ordering::Relaxed),
            "tunUdpFlowFull":self.tun_udp_flow_full.load(Ordering::Relaxed),
            "tunUdpRouteFull":self.tun_udp_route_full.load(Ordering::Relaxed),
            "tunUdpEvicted":self.tun_udp_evicted.load(Ordering::Relaxed),
            "tunUdpFailed":self.tun_udp_failed.load(Ordering::Relaxed),
            "tunUdpBurst":self.tun_udp_burst.load(Ordering::Relaxed),
            "tunUdpBurstPeak":self.tun_udp_burst_peak.load(Ordering::Relaxed),
            "tunUdpSendFull":self.tun_udp_send_full.load(Ordering::Relaxed),
            "tunUdpReplyFull":self.tun_udp_reply_full.load(Ordering::Relaxed),
            "tunFdDropped":self.tun_fd_dropped.load(Ordering::Relaxed),
            "tunOutputFull":self.tun_output_full.load(Ordering::Relaxed),
            "tunInputFull":self.tun_input_full.load(Ordering::Relaxed),
            "tunDnsCurrent":self.tun_dns_current.load(Ordering::Relaxed),
            "tunPressure":self.tun_pressure.load(Ordering::Relaxed),
            "tunPressureDrops":self.tun_pressure_drops.load(Ordering::Relaxed),
            "rejectedRoutes":self.rejected.load(Ordering::Relaxed)
        })
    }
}

struct Counted<'a, T>(T, &'a AtomicU64, &'a AtomicU64);
impl<T: AsyncRead + Unpin> AsyncRead for Counted<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.0).poll_read(cx, buf))?;
        self.2
            .fetch_add((buf.filled().len() - n) as u64, Ordering::Relaxed);
        self.1
            .fetch_add((buf.filled().len() - n) as u64, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(Pin::new(&mut self.0).poll_write(cx, buf))?;
        self.2.fetch_add(n as u64, Ordering::Relaxed);
        self.1.fetch_add(n as u64, Ordering::Relaxed);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

pub async fn relay(
    streams: (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    remote: (crate::wire::Link, bool, crate::control::Trace),
    early: Vec<u8>,
    meters: &Metrics,
) -> io::Result<()> {
    struct Active<'a>(&'a AtomicU64);
    impl Drop for Active<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    meters.active_tcp.fetch_add(1, Ordering::Relaxed);
    let _active = Active(&meters.active_tcp);
    let (remote, direct, trace) = remote;
    trace
        .live
        .up
        .fetch_add(early.len() as u64, Ordering::Relaxed);
    let meters = meters.traffic(direct);
    meters
        .tcp_up
        .fetch_add(early.len() as u64, Ordering::Relaxed);
    let transfer = crate::relay::relay(
        (
            Counted(streams.0, &meters.tcp_up, &trace.live.up),
            Counted(streams.1, &meters.tcp_down, &trace.live.down),
        ),
        remote,
        early,
    );
    tokio::select! {
        _=trace.live.cancelled()=>Ok(()),
        result=transfer=>{if result.is_err(){trace.fail("io");} result}
    }
}
