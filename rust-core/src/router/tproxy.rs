//! UDP original destination comes from ancillary data, never from the
//! listening address. Only this task owns the transparent reply sockets.
use super::udp_pool::{Limits, Sessions, Stats};
use crate::{
    platform::{lan_udp::address, SocketPrep},
    Core,
};
use socket2::{Domain, Type};
use std::{
    collections::HashSet,
    io,
    mem::{self, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{io::Interest, net::UdpSocket as AsyncUdp, sync::mpsc};

fn socket(v6: bool) -> io::Result<socket2::Socket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let s = socket2::Socket::new(domain, Type::DGRAM, None)?;
    s.set_nonblocking(true)?;
    s.set_reuse_address(true)?;
    if v6 {
        s.set_only_v6(true)?;
        s.set_ip_transparent_v6(true)?;
    } else {
        s.set_ip_transparent_v4(true)?;
    }
    Ok(s)
}

fn listen(port: u16, v6: bool) -> io::Result<UdpSocket> {
    let s = socket(v6)?;
    let (level, option, ip) = if v6 {
        (
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVORIGDSTADDR,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        )
    } else {
        (
            libc::IPPROTO_IP,
            libc::IP_RECVORIGDSTADDR,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        )
    };
    let on: libc::c_int = 1;
    // SAFETY: on is a live integer with the size expected by setsockopt.
    if unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            option,
            ptr::from_ref(&on).cast(),
            size_of::<libc::c_int>() as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    s.bind(&SocketAddr::new(ip, port).into())?;
    Ok(s.into())
}

pub(super) fn interfaces() -> io::Result<HashSet<IpAddr>> {
    Ok(addresses()?.into_iter().map(|(_, ip)| ip).collect())
}

/// Every interface address with its interface's name.
pub(super) fn addresses() -> io::Result<Vec<(String, IpAddr)>> {
    let mut out = Vec::new();
    let mut list = ptr::null_mut();
    // SAFETY: getifaddrs supplies a list of family-sized socket addresses.
    // Copy their values while the list is alive, then free the head once.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut p = list;
        while !p.is_null() {
            let raw = (*p).ifa_addr;
            if !raw.is_null() {
                let len = match (*raw).sa_family as i32 {
                    libc::AF_INET => size_of::<libc::sockaddr_in>(),
                    libc::AF_INET6 => size_of::<libc::sockaddr_in6>(),
                    _ => 0,
                };
                if let Some(a) = address(raw.cast(), len) {
                    let name = std::ffi::CStr::from_ptr((*p).ifa_name).to_string_lossy();
                    out.push((name.into_owned(), a.ip().to_canonical()));
                }
            }
            p = (*p).ifa_next;
        }
        libc::freeifaddrs(list);
    }
    Ok(out)
}

type Datagram = (SocketAddr, SocketAddr, usize);

fn recv(s: &AsyncUdp, buf: &mut [u8]) -> io::Result<Option<Datagram>> {
    let mut control = [0usize; 16];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: name, control (word-aligned) and the data buffer live through
    // recvmsg. Check truncation and the control length before reading cmsg data.
    unsafe {
        let mut name: libc::sockaddr_storage = mem::zeroed();
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_name = ptr::from_mut(&mut name).cast();
        msg.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = mem::size_of_val(&control) as _;
        let n = libc::recvmsg(s.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
            return Ok(None);
        }
        let Some(src) = address(msg.msg_name.cast(), msg.msg_namelen as usize) else {
            return Ok(None);
        };
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let size = (*c).cmsg_len as usize;
            let header = libc::CMSG_LEN(0) as usize;
            let offset = c as usize - msg.msg_control as usize;
            // glibc uses size_t here, musl uses socklen_t.
            #[allow(clippy::unnecessary_cast)]
            let control_len = msg.msg_controllen as usize;
            if size < header || offset + size > control_len {
                return Ok(None);
            }
            if matches!(
                ((*c).cmsg_level, (*c).cmsg_type),
                (libc::IPPROTO_IP, libc::IP_ORIGDSTADDR)
                    | (libc::IPPROTO_IPV6, libc::IPV6_ORIGDSTADDR)
            ) {
                if let Some(dst) = address(libc::CMSG_DATA(c), size - header) {
                    if dst.port() != 0 && src.is_ipv4() == dst.is_ipv4() {
                        return Ok(Some((src, dst, n as usize)));
                    }
                }
                return Ok(None);
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    Ok(None)
}

async fn receive(s: Option<&AsyncUdp>, buf: &mut [u8]) -> io::Result<Option<Datagram>> {
    let Some(s) = s else {
        return std::future::pending().await;
    };
    s.async_io(Interest::READABLE, || recv(s, buf)).await
}

// The daemon must return data from the original remote port even when a
// local service exclusively owns that UDP port. Linux builds the IP header.
// One socket per family is shared by confirmed, live TPROXY routes only.
struct Replies {
    v4: socket2::Socket,
    v6: Option<socket2::Socket>,
    buf: Vec<u8>,
}

fn reply_socket(prep: &SocketPrep, v6: bool) -> io::Result<socket2::Socket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let s = socket2::Socket::new(domain, Type::RAW, Some(socket2::Protocol::UDP))?;
    // A raw UDP socket also gets copies of incoming packets. Reject them
    // at this socket only, before they can occupy receive memory.
    s.attach_filter(&[socket2::SockFilter::new(
        (libc::BPF_RET | libc::BPF_K) as u16,
        0,
        0,
        0,
    )])?;
    s.set_nonblocking(true)?;
    if v6 {
        s.set_ip_transparent_v6(true)?;
    } else {
        s.set_ip_transparent_v4(true)?;
    }
    prep.mark(&s)?;
    // Every reply of every LAN client leaves through this one socket. A full
    // send buffer drops the datagram (EAGAIN), so size it for bursts beyond
    // net.core.wmem_max; the size is a ceiling, not an allocation.
    let size: libc::c_int = REPLY_SNDBUF;
    // SAFETY: size is a live integer with the size expected by setsockopt.
    let forced = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUFFORCE,
            ptr::from_ref(&size).cast(),
            size_of::<libc::c_int>() as _,
        )
    } == 0;
    if !forced {
        let _ = s.set_send_buffer_size(REPLY_SNDBUF as usize);
    }
    Ok(s)
}
const REPLY_SNDBUF: libc::c_int = 4 << 20;

pub(super) fn check_replies(prep: &SocketPrep, v6: bool) -> io::Result<()> {
    Replies::new(prep, v6).map(drop)
}

impl Replies {
    fn new(prep: &SocketPrep, v6: bool) -> io::Result<Self> {
        Ok(Self {
            v4: reply_socket(prep, false)?,
            v6: v6.then(|| reply_socket(prep, true)).transpose()?,
            buf: Vec::new(),
        })
    }

    fn send(&mut self, from: SocketAddr, mut to: SocketAddr, data: &[u8]) -> io::Result<()> {
        use smoltcp::wire::UdpPacket;
        let mut control = [0usize; 8];
        let (s, level, kind, info_size) = match (from, to) {
            (SocketAddr::V4(_), SocketAddr::V4(_)) => (
                &self.v4,
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                size_of::<libc::in_pktinfo>(),
            ),
            (SocketAddr::V6(_), SocketAddr::V6(_)) => (
                self.v6.as_ref().ok_or(io::ErrorKind::AddrNotAvailable)?,
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                size_of::<libc::in6_pktinfo>(),
            ),
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let len = data
            .len()
            .checked_add(8)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(io::ErrorKind::InvalidInput)?;
        self.buf.resize(len as usize, 0);
        let mut udp = UdpPacket::new_unchecked(&mut self.buf[..]);
        udp.set_src_port(from.port());
        udp.set_dst_port(to.port());
        udp.set_len(len);
        udp.payload_mut().copy_from_slice(data);
        udp.fill_checksum(&from.ip().into(), &to.ip().into());

        // SAFETY: the zeroed storage is word-aligned and large enough for
        // one cmsghdr and the selected pktinfo. No reference escapes sendmsg.
        let ancillary = unsafe {
            let space = libc::CMSG_SPACE(info_size as _) as usize;
            assert!(space <= mem::size_of_val(&control));
            let c = control.as_mut_ptr().cast::<libc::cmsghdr>();
            (*c).cmsg_level = level;
            (*c).cmsg_type = kind;
            (*c).cmsg_len = libc::CMSG_LEN(info_size as _) as _;
            let info = libc::CMSG_DATA(c);
            match from.ip() {
                IpAddr::V4(ip) => {
                    (*info.cast::<libc::in_pktinfo>()).ipi_spec_dst.s_addr =
                        u32::from_ne_bytes(ip.octets())
                }
                IpAddr::V6(ip) => {
                    (*info.cast::<libc::in6_pktinfo>()).ipi6_addr.s6_addr = ip.octets()
                }
            }
            std::slice::from_raw_parts(control.as_ptr().cast::<u8>(), space)
        };
        // The raw destination sockaddr carries no transport port.
        to.set_port(0);
        let dest = socket2::SockAddr::from(to);
        let bufs = [io::IoSlice::new(&self.buf)];
        let msg = socket2::MsgHdr::new()
            .with_addr(&dest)
            .with_buffers(&bufs)
            .with_control(ancillary);
        if s.sendmsg(&msg, 0)? != len as usize {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

pub(super) struct Listeners {
    replies: Replies,
    v4: UdpSocket,
    v6: Option<UdpSocket>,
    port: u16,
}
impl Listeners {
    pub fn bind(prep: &SocketPrep, port: u16, ipv6: bool) -> io::Result<Option<Self>> {
        if port == 0 {
            return Ok(None);
        }
        Ok(Some(Self {
            replies: Replies::new(prep, ipv6)?,
            v4: listen(port, false)?,
            v6: ipv6.then(|| listen(port, true)).transpose()?,
            port,
        }))
    }

    pub fn start(self, core: &Core, limits: Limits) -> io::Result<()> {
        let handle = core.worker();
        let _scope = handle.enter();
        let v4 = AsyncUdp::from_std(self.v4)?;
        let v6 = self.v6.map(AsyncUdp::from_std).transpose()?;
        let mut local = interfaces()?;
        let state = core.state.clone();
        let mut changes = state.reload.subscribe();
        let stats = Arc::new(Stats::new(limits));
        super::gateway::of(&state)
            .ok_or(io::ErrorKind::NotFound)?
            .tproxy
            .set(stats.clone())
            .map_err(|_| io::ErrorKind::AlreadyExists)?;
        let workers = core.workers.iter().map(|w| w.handle.clone()).collect();
        let (tx, mut rx) = mpsc::channel(512);
        let mut sessions = Sessions::new(state, stats.clone(), workers, tx);
        handle.spawn(async move {
            let mut a = vec![0; 65536];
            let mut b = vec![0; if v6.is_some() { 65536 } else { 0 }];
            let mut replies = self.replies;
            let mut received = 0u32;
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                let (packet, buf) = tokio::select! {
                    result=receive(Some(&v4),&mut a)=>(result,&a),
                    result=receive(v6.as_ref(),&mut b)=>(result,&b),
                    Some(reply)=rx.recv()=>{
                        if let Some((pair,data,_budget))=sessions.take_reply(reply, !changes.has_changed().unwrap_or(true))
                        {
                            match replies.send(pair.1,pair.0,&data) {
                                Ok(()) => stats.reply_sent(pair.1.port()),
                                Err(err) if err.kind()==io::ErrorKind::WouldBlock => stats.reply_busy(),
                                Err(err) => stats.reply_error("send",&err),
                            }
                        }
                        continue
                    }
                    Some(done)=sessions.tasks.join_next()=>{
                        if let Ok((pair,serial))=done{sessions.finished(pair,serial)}
                        continue
                    }
                    _=tick.tick()=>{
                        let now=Instant::now();
                        if let Ok(addrs)=interfaces(){local=addrs;}
                        sessions.reap(now);
                        continue
                    }
                    changed=changes.changed()=>{
                        if changed.is_err(){break}
                        sessions.reset();
                        continue
                    }
                };
                match packet {
                    Ok(Some((src, dst, n))) => {
                        if changes.has_changed().unwrap_or(true) {
                            changes.borrow_and_update();
                            sessions.reset();
                        }
                        let is_local = |ip: IpAddr| ip.is_loopback() || local.contains(&ip);
                        // A direct datagram to the listener is not a TPROXY flow.
                        if dst.ip().is_unspecified()
                            || dst.ip().is_multicast()
                            || is_local(dst.ip())
                        {
                            continue;
                        }
                        sessions.dispatch((src, dst), is_local(src.ip()), self.port, &buf[..n]);
                        // A continuously readable listener shares a worker with route writers.
                        received = received.wrapping_add(1);
                        if received.is_multiple_of(32) {
                            tokio::task::yield_now().await;
                        }
                    }
                    Ok(None) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        eprintln!("approuted: UDP recvmsg: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        Ok(())
    }
}
