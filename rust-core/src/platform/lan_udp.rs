//! Answers each datagram from the address it reached (PL1 class A; RR2).
//! nftables REDIRECT rewrites a LAN query to one address of br-lan; with
//! several there (ULA, GUA, link-local, extra IPv4) the kernel's own source
//! choice for the reply can differ, and conntrack then cannot turn it back
//! into the reply from port 53 the client waits for. Linux reports and sets
//! the address with IP_PKTINFO / IPV6_PKTINFO; elsewhere a reply leaves as
//! the kernel chooses.
#[cfg(target_os = "linux")]
mod imp {
    use std::{
        io,
        mem::{self, size_of},
        net::{IpAddr, SocketAddr, SocketAddrV6},
        os::fd::AsRawFd,
        ptr,
    };
    use tokio::{io::Interest, net::UdpSocket};

    // SAFETY: caller provides at least len readable bytes of Linux sockaddr data.
    // Ancillary payloads need not have sockaddr_storage alignment.
    pub(crate) unsafe fn address(raw: *const u8, len: usize) -> Option<SocketAddr> {
        if len < size_of::<libc::sa_family_t>() {
            return None;
        }
        match raw.cast::<libc::sa_family_t>().read_unaligned() as i32 {
            libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
                let a = raw.cast::<libc::sockaddr_in>().read_unaligned();
                Some(SocketAddr::from((
                    a.sin_addr.s_addr.to_ne_bytes(),
                    u16::from_be(a.sin_port),
                )))
            }
            libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
                let a = raw.cast::<libc::sockaddr_in6>().read_unaligned();
                Some(SocketAddr::V6(SocketAddrV6::new(
                    a.sin6_addr.s6_addr.into(),
                    u16::from_be(a.sin6_port),
                    0,
                    a.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    /// The local address a datagram arrived at, and on which interface.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Local {
        ip: IpAddr,
        ifindex: u32,
    }

    /// Ask the kernel to report each datagram's local address.
    pub(crate) fn enable(s: &std::net::UdpSocket) -> io::Result<()> {
        let (level, name) = if s.local_addr()?.is_ipv6() {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        } else {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
        };
        let on: libc::c_int = 1;
        // SAFETY: on is a live integer of the size setsockopt expects.
        let rc = unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                level,
                name,
                ptr::from_ref(&on).cast(),
                size_of::<libc::c_int>() as _,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// A datagram with its sender and, where `enable` was called (`local`),
    /// the address it reached.
    pub(crate) async fn recv(
        s: &UdpSocket,
        buf: &mut [u8],
        local: bool,
    ) -> io::Result<(usize, SocketAddr, Option<Local>)> {
        if !local {
            let (n, peer) = s.recv_from(buf).await?;
            return Ok((n, peer, None));
        }
        s.async_io(Interest::READABLE, || recv_now(s, buf)).await
    }

    fn recv_now(s: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<Local>)> {
        let mut control = [0usize; 8];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: name, control (word-aligned) and the data buffer live through
        // recvmsg. Each cmsg is bounds-checked before its data is read.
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
            let peer = address(msg.msg_name.cast(), msg.msg_namelen as usize)
                .ok_or(io::ErrorKind::InvalidData)?;
            let mut local = None;
            let mut c = if msg.msg_flags & libc::MSG_CTRUNC == 0 {
                libc::CMSG_FIRSTHDR(&msg)
            } else {
                ptr::null_mut()
            };
            while !c.is_null() {
                let size = (*c).cmsg_len as usize;
                let header = libc::CMSG_LEN(0) as usize;
                let offset = c as usize - msg.msg_control as usize;
                // glibc uses size_t here, musl uses socklen_t.
                #[allow(clippy::unnecessary_cast)]
                let control_len = msg.msg_controllen as usize;
                if size < header || offset + size > control_len {
                    break;
                }
                let data = libc::CMSG_DATA(c);
                match ((*c).cmsg_level, (*c).cmsg_type) {
                    (libc::IPPROTO_IP, libc::IP_PKTINFO)
                        if size - header >= size_of::<libc::in_pktinfo>() =>
                    {
                        let info = data.cast::<libc::in_pktinfo>().read_unaligned();
                        local = Some(Local {
                            ip: IpAddr::from(info.ipi_addr.s_addr.to_ne_bytes()),
                            ifindex: info.ipi_ifindex as u32,
                        });
                    }
                    (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                        if size - header >= size_of::<libc::in6_pktinfo>() =>
                    {
                        let info = data.cast::<libc::in6_pktinfo>().read_unaligned();
                        local = Some(Local {
                            ip: IpAddr::from(info.ipi6_addr.s6_addr),
                            ifindex: info.ipi6_ifindex,
                        });
                    }
                    _ => {}
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            Ok((n as usize, peer, local.filter(|l| !l.ip.is_unspecified())))
        }
    }

    /// Reply from the address the query reached; without one, as before.
    pub(crate) async fn send(
        s: &UdpSocket,
        data: &[u8],
        to: SocketAddr,
        local: Option<Local>,
    ) -> io::Result<usize> {
        let Some(local) = local else {
            return s.send_to(data, to).await;
        };
        let v6 = s.local_addr()?.is_ipv6();
        s.async_io(Interest::WRITABLE, || send_now(s, data, to, local, v6))
            .await
    }

    fn send_now(
        s: &UdpSocket,
        data: &[u8],
        to: SocketAddr,
        local: Local,
        v6: bool,
    ) -> io::Result<usize> {
        let mut control = [0usize; 8];
        // SAFETY: the zeroed storage is word-aligned and large enough for one
        // cmsghdr and the selected pktinfo. No reference escapes sendmsg.
        let ancillary = unsafe {
            let (level, kind, info_size) = if v6 {
                (
                    libc::IPPROTO_IPV6,
                    libc::IPV6_PKTINFO,
                    size_of::<libc::in6_pktinfo>(),
                )
            } else {
                (
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    size_of::<libc::in_pktinfo>(),
                )
            };
            let space = libc::CMSG_SPACE(info_size as _) as usize;
            assert!(space <= mem::size_of_val(&control));
            let c = control.as_mut_ptr().cast::<libc::cmsghdr>();
            (*c).cmsg_level = level;
            (*c).cmsg_type = kind;
            (*c).cmsg_len = libc::CMSG_LEN(info_size as _) as _;
            let info = libc::CMSG_DATA(c);
            match (v6, local.ip) {
                // A dual-stack socket names an IPv4 source in its mapped form.
                // Only a link-local source needs the query's interface; others
                // leave the route to the kernel (a rebuilt bridge gets a new index).
                (true, ip) => {
                    let (ip, scoped) = match ip {
                        IpAddr::V4(ip) => (ip.to_ipv6_mapped(), false),
                        IpAddr::V6(ip) => (ip, ip.is_unicast_link_local()),
                    };
                    let p = info.cast::<libc::in6_pktinfo>();
                    (*p).ipi6_addr.s6_addr = ip.octets();
                    (*p).ipi6_ifindex = if scoped { local.ifindex } else { 0 };
                }
                (false, IpAddr::V4(ip)) => {
                    (*info.cast::<libc::in_pktinfo>()).ipi_spec_dst.s_addr =
                        u32::from_ne_bytes(ip.octets());
                }
                (false, IpAddr::V6(_)) => return Err(io::ErrorKind::InvalidInput.into()),
            }
            std::slice::from_raw_parts(control.as_ptr().cast::<u8>(), space)
        };
        let dest = socket2::SockAddr::from(to);
        let bufs = [io::IoSlice::new(data)];
        let msg = socket2::MsgHdr::new()
            .with_addr(&dest)
            .with_buffers(&bufs)
            .with_control(ancillary);
        socket2::SockRef::from(s).sendmsg(&msg, 0)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // Every 127/8 address is local on lo, so 127.0.0.2 is a second address
        // of the same interface, like a GUA beside a ULA on br-lan.
        async fn answers_from_the_queried_address(server: std::net::UdpSocket) {
            enable(&server).unwrap();
            server.set_nonblocking(true).unwrap();
            let port = server.local_addr().unwrap().port();
            let server = UdpSocket::from_std(server).unwrap();
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            // A connected client accepts only replies from where it asked.
            client.connect(("127.0.0.2", port)).await.unwrap();
            client.send(b"q").await.unwrap();
            let mut buf = [0; 16];
            let (n, peer, local) = recv(&server, &mut buf, true).await.unwrap();
            assert_eq!(&buf[..n], b"q");
            let local = local.unwrap();
            assert_eq!(local.ip.to_canonical(), IpAddr::from([127, 0, 0, 2]));
            // The kernel's own choice would answer from 127.0.0.1: lost.
            send(&server, b"x", peer, None).await.unwrap();
            let wait = std::time::Duration::from_millis(300);
            assert!(tokio::time::timeout(wait, client.recv(&mut buf))
                .await
                .is_err());
            send(&server, b"a", peer, Some(local)).await.unwrap();
            let got =
                tokio::time::timeout(std::time::Duration::from_secs(2), client.recv(&mut buf))
                    .await
                    .expect("reply from the queried address")
                    .unwrap();
            assert_eq!(&buf[..got], b"a");
        }

        #[tokio::test]
        async fn ipv4_socket_replies_from_the_queried_address() {
            answers_from_the_queried_address(std::net::UdpSocket::bind("0.0.0.0:0").unwrap()).await;
        }

        #[tokio::test]
        async fn dual_stack_socket_replies_from_the_queried_address() {
            let s = crate::platform::sys::wildcard("[::]:0".parse().unwrap(), socket2::Type::DGRAM)
                .unwrap();
            answers_from_the_queried_address(s.into()).await;
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::{io, net::SocketAddr};
    use tokio::net::UdpSocket;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Local;

    pub(crate) fn enable(_: &std::net::UdpSocket) -> io::Result<()> {
        Ok(())
    }

    pub(crate) async fn recv(
        s: &UdpSocket,
        buf: &mut [u8],
        _local: bool,
    ) -> io::Result<(usize, SocketAddr, Option<Local>)> {
        let (n, peer) = s.recv_from(buf).await?;
        Ok((n, peer, None))
    }

    pub(crate) async fn send(
        s: &UdpSocket,
        data: &[u8],
        to: SocketAddr,
        _: Option<Local>,
    ) -> io::Result<usize> {
        s.send_to(data, to).await
    }
}

pub(crate) use imp::*;
