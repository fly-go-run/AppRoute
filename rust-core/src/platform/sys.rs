//! Class A: real system differences, wrapped so shared code calls one
//! function on every target. Each wrapper is a no-op or `None` where the
//! system has nothing to offer.
#[cfg(unix)]
use std::{io, os::fd::AsFd};

/// Flags for a `send` that must not raise SIGPIPE. Apple sockets carry
/// SO_NOSIGPIPE instead (`no_sigpipe`).
#[cfg(target_vendor = "apple")]
pub(crate) const SEND_NOSIGNAL: libc::c_int = 0;
#[cfg(all(unix, not(target_vendor = "apple")))]
pub(crate) const SEND_NOSIGNAL: libc::c_int = libc::MSG_NOSIGNAL;

/// Sets SO_NOSIGPIPE where the system has it (Apple); elsewhere writes
/// pass MSG_NOSIGNAL (`SEND_NOSIGNAL`) or the runtime ignores SIGPIPE.
#[cfg(unix)]
pub(crate) fn no_sigpipe(socket: &impl AsFd) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    socket2::SockRef::from(socket).set_nosigpipe(true)?;
    #[cfg(not(target_vendor = "apple"))]
    let _ = socket;
    Ok(())
}

/// Binds a socket to the interface with `index` for traffic to `peer`
/// (IP_BOUND_IF on Apple, SO_BINDTOIFINDEX on Linux and Android).
#[cfg(unix)]
pub(crate) fn bind_interface(
    socket: &impl AsFd,
    peer: std::net::SocketAddr,
    index: std::num::NonZeroU32,
) -> io::Result<()> {
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    {
        let socket = socket2::SockRef::from(socket);
        if peer.is_ipv4() {
            socket.bind_device_by_index_v4(Some(index))
        } else {
            socket.bind_device_by_index_v6(Some(index))
        }
    }
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, peer, index);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Sets SO_MARK (Linux and Android).
#[cfg(unix)]
pub(crate) fn set_mark(socket: &impl AsFd, mark: u32) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        socket2::SockRef::from(socket).set_mark(mark)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, mark);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The process's remaining dirty-memory allowance, where the system reports
/// one (iOS `os_proc_available_memory`).
pub(crate) fn available_memory() -> Option<usize> {
    #[cfg(target_os = "ios")]
    {
        extern "C" {
            fn os_proc_available_memory() -> usize;
        }
        // SAFETY: a libSystem query without arguments.
        let available = unsafe { os_proc_available_memory() };
        // A standalone simulator process has no app dirty-memory limit
        // and reports zero. On devices, zero must remain critical.
        if available != 0 || !cfg!(target_abi = "sim") {
            return Some(available);
        }
    }
    None
}

/// The system hosts file, where a desktop host shares it with the core
/// (macOS). At most 1 MiB, cut at a line end.
pub(crate) fn system_hosts_file() -> Option<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        // Read the host's fixed system path only; no user-supplied file
        // paths. Restrict both input and retained records.
        use std::io::Read;
        let mut raw = Vec::new();
        let _ =
            std::fs::File::open("/etc/hosts").and_then(|f| f.take(1_048_577).read_to_end(&mut raw));
        if raw.len() > 1_048_576 {
            raw.truncate(1_048_576);
            raw.truncate(raw.iter().rposition(|b| *b == b'\n').unwrap_or(0));
        }
        Some(raw)
    }
    #[cfg(not(target_os = "macos"))]
    None
}

/// Whether `system_trust` evaluates certificates with the system's own
/// trust store (Apple Security framework); elsewhere the bundled web PKI
/// roots apply.
pub(crate) const SYSTEM_TRUST: bool = cfg!(any(target_os = "macos", target_os = "ios"));

/// Evaluates a server chain with the system trust store. Only called where
/// `SYSTEM_TRUST` holds; elsewhere it denies.
pub(crate) fn system_trust(
    leaf: &[u8],
    chain: &[&[u8]],
    name: &str,
    ocsp: &[u8],
) -> Result<(), ()> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use security_framework::{
            certificate::SecCertificate, policy::SecPolicy, secure_transport::SslProtocolSide,
            trust::SecTrust,
        };
        let certs = std::iter::once(leaf)
            .chain(chain.iter().copied())
            .map(|der| SecCertificate::from_der(der).map_err(|_| ()))
            .collect::<Result<Vec<_>, _>>()?;
        let policy = SecPolicy::create_ssl(SslProtocolSide::SERVER, Some(name));
        let mut trust = SecTrust::create_with_certificates(&certs, &[policy]).map_err(|_| ())?;
        // Never trigger extra outbound traffic during an extension handshake.
        trust.set_network_fetch_allowed(false).map_err(|_| ())?;
        if !ocsp.is_empty() {
            trust
                .set_trust_ocsp_response(std::iter::once(ocsp))
                .map_err(|_| ())?;
        }
        trust.evaluate_with_error().map_err(|_| ())
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        let _ = (leaf, chain, name, ocsp);
        Err(())
    }
}

/// mDNSResponder's query API (`dns/scoped.rs`). Where the system has none,
/// every call reports `kDNSServiceErr_ServiceNotRunning`, which the caller
/// answers by asking its upstream servers instead (`SystemDns::Upstreams`).
#[cfg(unix)]
pub(crate) mod dnssd {
    use std::ffi::{c_char, c_int, c_void};

    pub(crate) type ServiceRef = *mut c_void;
    pub(crate) type Reply = unsafe extern "C" fn(
        ServiceRef,
        u32,
        u32,
        i32,
        *const c_char,
        u16,
        u16,
        u16,
        *const c_void,
        u32,
        *mut c_void,
    );

    #[cfg(target_vendor = "apple")]
    extern "C" {
        pub(crate) fn DNSServiceQueryRecord(
            sd: *mut ServiceRef,
            flags: u32,
            interface: u32,
            fullname: *const c_char,
            rrtype: u16,
            rrclass: u16,
            reply: Reply,
            context: *mut c_void,
        ) -> i32;
        pub(crate) fn DNSServiceRefSockFD(sd: ServiceRef) -> c_int;
        pub(crate) fn DNSServiceProcessResult(sd: ServiceRef) -> i32;
        pub(crate) fn DNSServiceRefDeallocate(sd: ServiceRef);
    }

    #[cfg(not(target_vendor = "apple"))]
    pub(crate) use none::*;
    #[cfg(not(target_vendor = "apple"))]
    #[allow(non_snake_case, clippy::too_many_arguments)]
    mod none {
        use super::*;
        pub(crate) const SERVICE_NOT_RUNNING: i32 = -65563;
        pub(crate) unsafe fn DNSServiceQueryRecord(
            _: *mut ServiceRef,
            _: u32,
            _: u32,
            _: *const c_char,
            _: u16,
            _: u16,
            _: Reply,
            _: *mut c_void,
        ) -> i32 {
            SERVICE_NOT_RUNNING
        }
        pub(crate) unsafe fn DNSServiceRefSockFD(_: ServiceRef) -> c_int {
            -1
        }
        pub(crate) unsafe fn DNSServiceProcessResult(_: ServiceRef) -> i32 {
            SERVICE_NOT_RUNNING
        }
        pub(crate) unsafe fn DNSServiceRefDeallocate(_: ServiceRef) {}
    }
}

/// A wildcard socket that accepts both families: Linux may default to
/// net.ipv6.bindv6only=1, and an IPv6 wildcard gateway port must still take
/// IPv4 (REDIRECT) traffic.
pub(crate) fn wildcard(
    addr: std::net::SocketAddr,
    kind: socket2::Type,
) -> std::io::Result<socket2::Socket> {
    let s = socket2::Socket::new(socket2::Domain::IPV6, kind, None)?;
    s.set_only_v6(false)?;
    s.set_reuse_address(kind == socket2::Type::STREAM)?;
    s.bind(&addr.into())?;
    Ok(s)
}

/// A TCP listener on `addr`; an IPv6 wildcard takes both families
/// (`wildcard`).
pub(crate) fn listener(addr: std::net::SocketAddr) -> std::io::Result<std::net::TcpListener> {
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let socket = wildcard(addr, socket2::Type::STREAM)?;
        socket.listen(256)?;
        Ok(socket.into())
    } else {
        std::net::TcpListener::bind(addr)
    }
}
