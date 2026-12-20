//! `HostCaps`: what the host provides at run time for one core instance.
//! Every resolver of the instance shares it (`dns::Resolver::caps`), so a
//! socket dialed for that instance finds it without a process global.
use super::{sys, Platform};
#[cfg(unix)]
use std::os::fd::AsFd;
use std::{
    io,
    net::SocketAddr,
    num::NonZeroU32,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

pub(crate) struct HostCaps {
    pub socket: SocketPrep,
    pub system_dns: super::SystemDns,
    pub memory: MemorySource,
}

impl HostCaps {
    /// `mark`: the router daemon's SO_MARK for every outbound and DNS
    /// listener socket; a marked instance never asks the system resolver.
    pub(crate) fn new(platform: &Platform, mark: Option<u32>) -> Self {
        Self {
            socket: SocketPrep::new(platform.budget.tcp_keepalive_idle_secs, mark),
            system_dns: platform.system_dns(),
            memory: platform.memory(),
        }
    }
}

/// Prepares the instance's outbound sockets: the host's interface binding
/// (iOS, `{"op":"network","interface":…}`) and the router's SO_MARK.
pub(crate) struct SocketPrep {
    interface: AtomicU32,
    keepalive: AtomicU32,
    mark: Option<u32>,
    /// Every `prepare` as (peer, interface, keepalive): the two-instance test.
    #[cfg(test)]
    pub(crate) seen: std::sync::Mutex<Vec<(SocketAddr, u32, u32)>>,
}

impl SocketPrep {
    pub(crate) const fn new(keepalive_secs: u32, mark: Option<u32>) -> Self {
        Self {
            interface: AtomicU32::new(0),
            keepalive: AtomicU32::new(keepalive_secs),
            mark,
            #[cfg(test)]
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// No host behind it: a probe from a share link, a fetch without a core.
    pub(crate) fn unbound() -> &'static Self {
        static UNBOUND: SocketPrep =
            SocketPrep::new(Platform::current().budget.tcp_keepalive_idle_secs, None);
        &UNBOUND
    }

    /// The physical interface to bind to, 0 for none.
    pub(crate) fn set_interface(&self, index: u32) {
        self.interface.store(index, Ordering::Relaxed);
    }

    /// The host's TCP keepalive idle time, kept within 300–600 s.
    pub(crate) fn set_keepalive(&self, secs: u32) {
        self.keepalive
            .store(secs.clamp(300, 600), Ordering::Relaxed);
    }

    pub(crate) fn interface(&self) -> Option<NonZeroU32> {
        NonZeroU32::new(self.interface.load(Ordering::Relaxed))
    }

    pub(crate) fn keepalive(&self) -> Duration {
        Duration::from_secs(u64::from(self.keepalive.load(Ordering::Relaxed)))
    }

    /// The one hook every outbound socket of the instance passes before it
    /// connects to `peer`.
    #[cfg(unix)]
    pub(crate) fn prepare(&self, socket: &impl AsFd, peer: SocketAddr) -> io::Result<()> {
        #[cfg(test)]
        self.seen.lock().unwrap().push((
            peer,
            self.interface.load(Ordering::Relaxed),
            self.keepalive.load(Ordering::Relaxed),
        ));
        if let Some(index) = self.interface().filter(|_| !peer.ip().is_loopback()) {
            sys::bind_interface(socket, peer, index)?;
        }
        self.mark(socket)
    }

    /// Marks a socket that is not dialed (the router's DNS listeners and
    /// UDP reply sockets).
    #[cfg(unix)]
    pub(crate) fn mark(&self, socket: &impl AsFd) -> io::Result<()> {
        if let Some(value) = self.mark {
            sys::set_mark(socket, value)
                .inspect_err(|err| eprintln!("approuted: SO_MARK failed: {err}"))?;
        }
        Ok(())
    }

    /// A marked (router) instance must name an explicit resolver.
    pub(crate) fn allow_system_lookup(&self) -> io::Result<()> {
        if self.mark.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "router requires explicit DNS",
            ));
        }
        Ok(())
    }

    /// A UDP socket bound to `local`, prepared for `peer`, non-blocking.
    #[cfg(unix)]
    pub(crate) fn outbound_udp(
        &self,
        local: impl std::net::ToSocketAddrs,
        peer: SocketAddr,
    ) -> io::Result<std::net::UdpSocket> {
        let socket = std::net::UdpSocket::bind(local)?;
        self.prepare(&socket, peer)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

/// Where TUN admission reads memory pressure besides the host's report
/// (`ar_core_tun_pressure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemorySource {
    /// The host's report alone.
    Host,
    /// The higher of the host's report and the core's own sample of the
    /// process's remaining allowance (`sys::available_memory`).
    Sampled,
}

/// One TUN stack's memory reading: a pressure level 0 normal, 1 elevated,
/// 2 critical.
pub(crate) struct Memory {
    source: MemorySource,
    level: u8,
    sampled_at: Instant,
    skipped: u8,
}

impl Memory {
    pub(crate) fn new(source: MemorySource) -> Self {
        Self {
            source,
            level: 0,
            sampled_at: Instant::now(),
            // Sample at the first admission.
            skipped: 16,
        }
    }

    /// The admission level for the host's report `host`. Samples on
    /// admission and pressure events (`force`), never per data packet.
    pub(crate) fn level(&mut self, host: u8, force: bool) -> u8 {
        if self.source == MemorySource::Host {
            return host;
        }
        if force || self.skipped >= 15 || self.sampled_at.elapsed() >= Duration::from_secs(1) {
            if let Some(available) = sys::available_memory() {
                self.level = headroom(self.level, available);
            }
            self.sampled_at = Instant::now();
            self.skipped = 0;
        } else {
            self.skipped += 1;
        }
        host.max(self.level)
    }
}

/// Elevated below 16 MiB, critical below 8 MiB; leaving a level needs
/// 18 / 10 MiB.
fn headroom(level: u8, bytes: usize) -> u8 {
    let mib = bytes >> 20;
    if mib < 8 || (level == 2 && mib < 10) {
        2
    } else if mib < 16 || (level > 0 && mib < 18) {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Target;

    #[test]
    fn memory_hysteresis() {
        let mut level = 0;
        for (available, expected) in [(19, 0), (15, 1), (17, 1), (7, 2), (9, 2), (10, 1), (18, 0)] {
            level = headroom(level, available << 20);
            assert_eq!(level, expected);
        }
    }

    #[test]
    fn host_only_memory_reports_the_host_level() {
        let mut m = Memory::new(MemorySource::Host);
        assert_eq!(m.level(2, true), 2);
        assert_eq!(m.level(0, true), 0);
        // A sampled source keeps its own level when the system has no
        // reading, and never reports less than the host.
        let mut m = Memory::new(MemorySource::Sampled);
        m.level = 1;
        if sys::available_memory().is_none() {
            assert_eq!(m.level(0, true), 1);
        }
        assert_eq!(m.level(2, true), 2);
    }

    #[test]
    fn ios_samples_memory_and_others_take_the_host_report() {
        for target in Target::ALL {
            let caps = HostCaps::new(&Platform::for_target(target), None);
            assert_eq!(
                caps.memory == MemorySource::Sampled,
                target == Target::Ios,
                "{target:?}"
            );
            assert_eq!(
                caps.socket.keepalive().as_secs(),
                u64::from(Platform::for_target(target).budget.tcp_keepalive_idle_secs)
            );
        }
    }

    #[test]
    fn host_keepalive_is_clamped_and_router_denies_system_lookups() {
        let prep = SocketPrep::new(60, None);
        prep.set_keepalive(30);
        assert_eq!(prep.keepalive(), Duration::from_secs(300));
        prep.set_keepalive(9000);
        assert_eq!(prep.keepalive(), Duration::from_secs(600));
        assert!(prep.allow_system_lookup().is_ok());
        let router = HostCaps::new(&Platform::for_target(Target::Router), Some(0x5000_5733));
        assert_eq!(
            router.socket.allow_system_lookup().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
