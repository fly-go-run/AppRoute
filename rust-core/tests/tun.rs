#![cfg(feature = "proxy")]
use approute_rust::{Core, Tunnel};
use serde_json::json;
use simple_dns::{rdata::RData, Name, Packet, Question, CLASS, TYPE};
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, TcpSeqNumber, UdpPacket,
};
use std::{
    io::{Read, Write},
    net::{IpAddr, TcpListener, UdpSocket},
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(2);
fn frame(addr: &str, port: u16, data: &[u8], tcp: Option<(i32, Option<i32>)>) -> Vec<u8> {
    let dst: IpAddr = addr.parse().unwrap();
    let src: IpAddr = if dst.is_ipv4() { "10.1.0.9" } else { "fd10::9" }
        .parse()
        .unwrap();
    let h = if dst.is_ipv4() { 20 } else { 40 };
    let size = h + data.len() + if tcp.is_none() { 8 } else { 20 };
    let mut bytes = vec![0; size];
    let proto = if tcp.is_some() {
        IpProtocol::Tcp
    } else {
        IpProtocol::Udp
    };
    if let (IpAddr::V4(a), IpAddr::V4(b)) = (src, dst) {
        let mut p = Ipv4Packet::new_unchecked(&mut bytes[..]);
        p.set_version(4);
        p.set_header_len(20);
        p.set_total_len(size as u16);
        p.set_hop_limit(64);
        p.set_next_header(proto);
        p.set_src_addr(a);
        p.set_dst_addr(b);
        p.fill_checksum();
    } else if let (IpAddr::V6(a), IpAddr::V6(b)) = (src, dst) {
        let mut p = Ipv6Packet::new_unchecked(&mut bytes[..]);
        p.set_version(6);
        p.set_payload_len((size - 40) as u16);
        p.set_hop_limit(64);
        p.set_next_header(proto);
        p.set_src_addr(a);
        p.set_dst_addr(b);
    }
    let (src, dst) = (IpAddress::from(src), IpAddress::from(dst));
    if let Some((seq, ack)) = tcp {
        let mut p = TcpPacket::new_unchecked(&mut bytes[h..]);
        p.set_src_port(31415);
        p.set_dst_port(port);
        p.set_header_len(20);
        p.set_window_len(32768);
        p.set_seq_number(TcpSeqNumber(seq));
        p.set_syn(ack.is_none());
        if let Some(ack) = ack {
            p.set_ack(true);
            p.set_ack_number(TcpSeqNumber(ack))
        }
        p.payload_mut().copy_from_slice(data);
        p.fill_checksum(&src, &dst);
    } else {
        let mut p = UdpPacket::new_unchecked(&mut bytes[h..]);
        p.set_src_port(31415);
        p.set_dst_port(port);
        p.set_len((8 + data.len()) as u16);
        p.payload_mut().copy_from_slice(data);
        p.fill_checksum(&src, &dst);
    }
    let mut out = vec![bytes[0] >> 4];
    out.extend((bytes.len() as u32).to_le_bytes());
    out.extend(bytes);
    out
}

fn receive(t: &Tunnel) -> Vec<Vec<u8>> {
    let mut buf = vec![0; 65536];
    let n = t.read(&mut buf, WAIT).unwrap();
    assert!(n > 0, "no reply");
    let mut offset = 0;
    let mut frames = vec![];
    while offset < n {
        let size = u32::from_le_bytes(buf[offset + 1..offset + 5].try_into().unwrap()) as usize;
        assert_eq!(buf[offset], buf[offset + 5] >> 4);
        offset += 5;
        frames.push(buf[offset..offset + size].to_vec());
        offset += size;
    }
    assert_eq!(offset, n);
    frames
}

#[test]
fn dns_both_families_atomic_batch_and_invalid_checksum() {
    let core=Core::start(r#"{"version":1,"dns":{"tunServers":["198.18.0.2","fd10::2"],"fakeIpRange":"198.18.0.1/16"},"rules":"MATCH,REJECT"}"#).unwrap();
    assert!(core.tunnel(0, "", "", "", false).is_err());
    let t = core.tunnel(1500, "", "", "", true).unwrap();
    let mut q = Packet::new_query(293);
    q.questions.push(Question::new(
        Name::new("foo.test").unwrap(),
        TYPE::A.into(),
        CLASS::IN.into(),
        false,
    ));
    let q = q.build_bytes_vec().unwrap();
    let v4 = frame("198.18.0.2", 53, &q, None);
    let v6 = frame("fd10::2", 53, &q, None);
    let mut bad = v4.clone();
    bad[15] ^= 1;
    assert!(t.inject(&bad).is_err());
    assert!(t
        .inject(&[v4.clone(), vec![6, 0, 0, 0, 0]].concat())
        .is_err());
    assert_eq!(
        t.read(&mut [0; 1600], Duration::from_millis(20)).unwrap(),
        0
    );
    assert_eq!(t.inject(&[v4, v6].concat()).unwrap(), 2);
    assert!(t.read(&mut [0; 30], Duration::ZERO).is_err());
    let mut replies = vec![];
    while replies.len() < 2 {
        replies.extend(receive(&t))
    }
    assert_eq!(replies.len(), 2);
    replies.sort_by_key(|r| r[0]);
    for (i, packet) in replies.iter().enumerate() {
        let (src, dst, h): (IpAddress, IpAddress, usize) = if i == 0 {
            let p = Ipv4Packet::new_checked(&packet[..]).unwrap();
            assert!(p.verify_checksum());
            assert_eq!(p.src_addr().to_string(), "198.18.0.2");
            assert_eq!(p.dst_addr().to_string(), "10.1.0.9");
            (p.src_addr().into(), p.dst_addr().into(), 20)
        } else {
            let p = Ipv6Packet::new_checked(&packet[..]).unwrap();
            assert_eq!(p.src_addr().to_string(), "fd10::2");
            (p.src_addr().into(), p.dst_addr().into(), 40)
        };
        let p = UdpPacket::new_checked(&packet[h..]).unwrap();
        assert!(p.verify_checksum(&src, &dst));
        assert_eq!(p.dst_port(), 31415);
        assert_eq!(p.src_port(), 53);
        let answer = Packet::parse(p.payload()).unwrap();
        assert_eq!(answer.id(), 293);
        assert!(
            matches!(&answer.answers[0].rdata,RData::A(a) if a.address.to_be_bytes()==[198,18,0,4])
        );
    }
}

#[test]
fn network_change_resets_established_tun_dns_tcp_and_releases_slots() {
    const DNS: &str = "198.18.0.2";
    let core = Core::start(r#"{"version":1,"dns":{"tunServers":["198.18.0.2"],"fakeIpRange":"198.18.0.1/16"},"rules":"MATCH,REJECT"}"#).unwrap();
    let t = core.tunnel(1500, "", "", "", false).unwrap();
    let wait_for_counts = |expected: u64| {
        let start = std::time::Instant::now();
        loop {
            let status: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
            if status["activeFlows"] == expected && status["traffic"]["tunTcpCurrent"] == expected {
                break;
            }
            assert!(
                start.elapsed() < WAIT,
                "expected {expected} TCP flows, got {status}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    };
    let send = |port, seq, ack| {
        let mut input = frame(DNS, 53, &[], Some((seq, ack)));
        let mut tcp = TcpPacket::new_unchecked(&mut input[25..]);
        tcp.set_src_port(port);
        tcp.fill_checksum(&IpAddress::v4(10, 1, 0, 9), &IpAddress::v4(198, 18, 0, 2));
        t.inject(&input).unwrap();
    };
    let open = |port| {
        send(port, 7, None);
        let syn = receive(&t);
        let p = TcpPacket::new_checked(&syn[0][20..]).unwrap();
        assert!(p.syn() && p.ack() && p.dst_port() == port);
        send(port, 8, Some(p.seq_number().0.wrapping_add(1)));
    };
    let mut ports: std::collections::HashSet<u16> = (35000..35032).collect();
    for &port in &ports {
        open(port);
    }
    wait_for_counts(ports.len() as u64);
    let event = |online, change| {
        let req = json!({"op":"network","online":online,"change":change});
        let response: serde_json::Value =
            serde_json::from_str(&core.control(&req.to_string()).unwrap()).unwrap();
        response["closed"].as_u64().unwrap()
    };
    assert_eq!(event(false, 1), 0);
    assert_eq!(event(true, 0), 0);
    assert_eq!(event(true, 3), ports.len() as u64);
    // Every old socket must reset without relying on a final ACK or the
    // DNS stream's 15s timeout. A new connection can reuse the same tuple.
    while !ports.is_empty() {
        for packet in receive(&t) {
            let tcp = TcpPacket::new_checked(&packet[20..]).unwrap();
            assert!(tcp.rst() && ports.remove(&tcp.dst_port()));
        }
    }
    wait_for_counts(0);
    open(35000);
    wait_for_counts(1);
}

#[test]
fn edns_large_answer_truncates_at_tun_mtu_then_succeeds_over_tcp() {
    use simple_dns::{rdata::OPT, PacketFlag, ResourceRecord};
    const DNS: &str = "10.73.0.2";
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.set_read_timeout(Some(WAIT)).unwrap();
    let config = json!({"version":1,"rules":"MATCH,REJECT","dns":{"tunServers":[DNS],"upstream":upstream.local_addr().unwrap()}});
    let core = Core::start(&config.to_string()).unwrap();
    let t = core.tunnel(1500, "", "", "", false).unwrap();
    let query = |host: &str, edns: bool| {
        let mut q = Packet::new_query(77);
        q.questions.push(Question::new(
            Name::new(host).unwrap(),
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        ));
        if edns {
            *q.opt_mut() = Some(OPT {
                udp_packet_size: 4096,
                opt_codes: vec![],
                version: 0,
            });
        }
        q.build_bytes_vec().unwrap()
    };
    let respond = |count: u8| {
        let mut b = [0; 4096];
        let (n, peer) = upstream.recv_from(&mut b).unwrap();
        let mut a = Packet::parse(&b[..n]).unwrap().into_reply();
        for i in 1..=count {
            a.answers.push(ResourceRecord::new(
                a.questions[0].qname.clone(),
                CLASS::IN,
                60,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, i).into()),
            ));
        }
        let bytes = a.build_bytes_vec_compressed().unwrap();
        upstream.send_to(&bytes, peer).unwrap();
        bytes.len()
    };
    for (host, count, expected) in [("second.test", 2, 61), ("sample.test", 100, 1629)] {
        t.inject(&frame(DNS, 53, &query(host, true), None)).unwrap();
        assert_eq!(respond(count), expected);
        let packets = receive(&t);
        assert!(packets[0].len() <= 1500);
        let answer = Packet::parse(&packets[0][28..]).unwrap();
        assert_eq!(answer.id(), 77);
        assert_eq!(answer.has_flags(PacketFlag::TRUNCATION), count == 100);
        assert_eq!(answer.answers.len(), if count == 100 { 0 } else { 2 });
        assert_eq!(answer.questions[0].qname.to_string(), host);
    }
    // Retry the same name over tunnel TCP without OPT, avoiding the UDP cache key.
    let send = |seq, ack, data: &[u8]| t.inject(&frame(DNS, 53, data, Some((seq, ack)))).unwrap();
    send(7, None, &[]);
    let syn = receive(&t);
    let mut ack = TcpPacket::new_checked(&syn[0][20..])
        .unwrap()
        .seq_number()
        .0
        .wrapping_add(1);
    send(8, Some(ack), &[]);
    let q = query("sample.test", false);
    let mut data = (q.len() as u16).to_be_bytes().to_vec();
    data.extend(q);
    send(8, Some(ack), &data);
    assert_eq!(respond(100), 1629);
    let mut result = Vec::new();
    for _ in 0..12 {
        for packet in receive(&t) {
            let p = TcpPacket::new_checked(&packet[20..]).unwrap();
            assert!(!p.rst());
            if p.payload().is_empty() {
                continue;
            }
            assert_eq!(p.seq_number().0, ack);
            result.extend_from_slice(p.payload());
            ack = ack.wrapping_add(p.payload().len() as i32);
            send(8 + data.len() as i32, Some(ack), &[]);
        }
        if result.len() >= 1631 {
            break;
        }
    }
    assert_eq!(result.len(), 1631);
    assert_eq!(u16::from_be_bytes([result[0], result[1]]), 1629);
    let answer = Packet::parse(&result[2..]).unwrap();
    assert_eq!(answer.id(), 77);
    assert!(!answer.has_flags(PacketFlag::TRUNCATION));
    assert_eq!(answer.answers.len(), 100);
}

#[test]
fn single_peer_udp_batch_survives_tunnel_admission() {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    let port = sock.local_addr().unwrap().port();
    let core = Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
    let t = core.tunnel(4064, "", "", "", false).unwrap();
    let batch: Vec<_> = (0..64u8)
        .flat_map(|id| frame("127.0.0.1", port, &[id; 64], None))
        .collect();
    assert_eq!(t.inject(&batch).unwrap(), 64);
    let mut buf = [0; 64];
    for id in 0..64u8 {
        assert_eq!(sock.recv_from(&mut buf).unwrap().0, buf.len());
        assert_eq!(buf, [id; 64]);
    }
    let stats: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(stats["traffic"]["tunUdpSendFull"], 0);
    assert_eq!(stats["traffic"]["tunUdpFailed"], 0);
}

#[test]
fn quic_refusal_quotes_the_original_transport_header() {
    use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet};
    for rule in ["MATCH,REJECT", "MATCH,n"] {
        let c = Core::start(
            &json!({"version":1,"rules":rule,"nodes":[
                {"name":"n","type":"socks5","server":"127.0.0.1","port":1,"udp":true}
            ]})
            .to_string(),
        )
        .unwrap();
        let t = c.tunnel(1500, "", "", "", false).unwrap();
        for ip in ["203.0.113.9", "2001:db8::9"] {
            let packet = frame(ip, 443, b"quic", None);
            t.inject(&packet).unwrap();
            let reply = &receive(&t)[0];
            if ip.contains(':') {
                let outer = Ipv6Packet::new_checked(&reply[..]).unwrap();
                assert_eq!(outer.next_header(), IpProtocol::Icmpv6);
                let icmp = Icmpv6Packet::new_checked(outer.payload()).unwrap();
                assert!(icmp.verify_checksum(&outer.src_addr(), &outer.dst_addr()));
                assert_eq!(&reply[40..42], &[1, 4]);
                assert_eq!(&reply[48..], &packet[5..53]);
            } else {
                let outer = Ipv4Packet::new_checked(&reply[..]).unwrap();
                assert!(outer.verify_checksum());
                assert_eq!(outer.next_header(), IpProtocol::Icmp);
                assert!(Icmpv4Packet::new_checked(outer.payload())
                    .unwrap()
                    .verify_checksum());
                assert_eq!(&reply[20..22], &[3, 3]);
                assert_eq!(&reply[28..], &packet[5..33]);
            }
        }
    }
}

#[test]
fn direct_udp_keeps_source_mapping_across_targets_and_unrelated_reload() {
    let core = Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
    let t = core.tunnel(1500, "", "", "", false).unwrap();
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    let exchange = |s: &UdpSocket, value: u8| {
        s.set_read_timeout(Some(WAIT)).unwrap();
        let port = s.local_addr().unwrap().port();
        t.inject(&frame("127.0.0.1", port, &[value], None)).unwrap();
        let mut bytes = [0; 1];
        let (_, peer) = s.recv_from(&mut bytes).unwrap();
        assert_eq!(bytes, [value]);
        s.send_to(&bytes, peer).unwrap();
        let reply = &receive(&t)[0];
        assert_eq!(&reply[20..22], &port.to_be_bytes());
        assert_eq!(&reply[28..], &[value]);
        peer
    };
    let first = exchange(&a, 1);
    assert_eq!(exchange(&b, 2), first);
    core.apply(r#"{"version":1,"rules":"DOMAIN,blocked.test,REJECT\nMATCH,DIRECT"}"#)
        .unwrap();
    assert_eq!(exchange(&a, 3), first);
}

#[test]
fn udp_identity_reload_and_strict() {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(350)))
        .unwrap();
    let core =
        Core::start(r#"{"version":1,"rules":"IN-USER,allowed,DIRECT\nMATCH,REJECT"}"#).unwrap();
    let t = core.tunnel(1500, "", "", "allowed", false).unwrap();
    let packet = frame(
        "127.0.0.1",
        sock.local_addr().unwrap().port(),
        b"test",
        None,
    );
    t.inject(&packet).unwrap();
    let mut buf = [0; 50];
    let (n, peer) = sock.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"test");
    sock.send_to(b"pong", peer).unwrap();
    let msg = receive(&t);
    assert_eq!(&msg[0][28..], b"pong");
    let strict = core.tunnel(1500, "", "", "allowed", true).unwrap();
    strict.inject(&packet).unwrap();
    assert!(sock.recv_from(&mut buf).is_err());
    core.apply(r#"{"version":1,"rules":"MATCH,REJECT"}"#)
        .unwrap();
    t.inject(&packet).unwrap();
    assert!(sock.recv_from(&mut buf).is_err());
}

#[test]
fn upstream_refusal_resets_instead_of_half_closing() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let core = Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
    let t = core.tunnel(1500, "", "", "", false).unwrap();
    t.inject(&frame("127.0.0.1", port, &[], Some((7, None))))
        .unwrap();
    let reply = receive(&t);
    let syn = TcpPacket::new_checked(&reply[0][20..]).unwrap();
    let ack = syn.seq_number().0.wrapping_add(1);
    t.inject(&frame("127.0.0.1", port, &[], Some((8, Some(ack)))))
        .unwrap();
    let reply = receive(&t);
    let end = TcpPacket::new_checked(&reply[0][20..]).unwrap();
    assert!(end.rst() && !end.fin());
}

#[test]
fn tcp_policy_reload_only_aborts_a_definite_new_reject() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let port = origin.local_addr().unwrap().port();
    let cfg = json!({"version":1,"nodes":[{"type":"http","name":"node","server":"127.0.0.1","port":8080}],
        "groups":[{"type":"select","name":"choice","members":["DIRECT","node"],"initial":"DIRECT"}],"rules":"MATCH,choice"});
    let core = Core::start(&cfg.to_string()).unwrap();
    let t = core.tunnel(1500, "", "", "", false).unwrap();
    let send = |seq, ack, bytes: &[u8]| {
        t.inject(&frame("127.0.0.1", port, bytes, Some((seq, ack))))
            .unwrap()
    };
    send(7, None, &[]);
    let syn = receive(&t);
    let ack = TcpPacket::new_checked(&syn[0][20..])
        .unwrap()
        .seq_number()
        .0
        .wrapping_add(1);
    send(8, Some(ack), &[]);
    let deadline = std::time::Instant::now() + WAIT;
    let mut peer = loop {
        match origin.accept() {
            Ok((s, _)) => break s,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(1))
            }
            Err(e) => panic!("{e}"),
        }
    };
    peer.set_nonblocking(false).unwrap();
    peer.set_read_timeout(Some(WAIT)).unwrap();
    core.select("choice", "node").unwrap();
    send(8, Some(ack), b"a");
    let mut b = [0];
    peer.read_exact(&mut b).unwrap();
    assert_eq!(b, [b'a']);
    core.apply(r#"{"version":1,"rules":"DST-PORT,1,REJECT\nMATCH,DIRECT"}"#)
        .unwrap();
    send(9, Some(ack), b"b");
    peer.read_exact(&mut b).unwrap();
    assert_eq!(b, [b'b']);
    core.apply(r#"{"version":1,"rules":"MATCH,REJECT"}"#)
        .unwrap();
    for _ in 0..4 {
        if receive(&t)
            .iter()
            .any(|p| TcpPacket::new_checked(&p[20..]).unwrap().rst())
        {
            return;
        }
    }
    panic!("expected TCP reset after explicit rejection");
}

#[test]
fn tcp_handshake_rules_and_echo() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let core = Core::start(
        &json!({"version":1,"rules":format!("DST-PORT,{port},DIRECT\nMATCH,REJECT")}).to_string(),
    )
    .unwrap();
    let t = core.tunnel(1500, "", "", "", false).unwrap();
    let peer = thread::spawn(move || {
        let mut s = origin.accept().unwrap().0;
        s.set_read_timeout(Some(WAIT)).unwrap();
        let mut buf = [0; 4];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        s.write_all(b"pong").unwrap();
    });
    let send = |seq, ack, bytes: &[u8]| {
        t.inject(&frame("127.0.0.1", port, bytes, Some((seq, ack))))
            .unwrap()
    };
    send(7, None, b"");
    let reply = receive(&t);
    let syn = TcpPacket::new_checked(&reply[0][20..]).unwrap();
    assert!(syn.syn() && syn.ack());
    assert_eq!(syn.ack_number().0, 8);
    let seq = syn.seq_number().0.wrapping_add(1);
    send(8, Some(seq), b"");
    send(8, Some(seq), b"ping");
    let mut payload = Vec::new();
    for _ in 0..4 {
        for msg in receive(&t) {
            let p = TcpPacket::new_checked(&msg[20..]).unwrap();
            assert!(!p.rst());
            payload.extend_from_slice(p.payload());
        }
        if payload.len() >= 4 {
            break;
        }
    }
    assert_eq!(payload, b"pong");
    peer.join().unwrap();
}

#[cfg(unix)]
#[test]
fn nonblocking_tun_fd_is_duplicated_and_reconnects() {
    use std::os::{fd::AsFd, unix::net::UnixDatagram};
    let core=Core::start(r#"{"version":1,"rules":"MATCH,REJECT","dns":{"fakeIpRange":"198.18.0.1/16","tunServers":["10.73.0.2"]}}"#).unwrap();
    for i in 0..2 {
        let (app, system) = UnixDatagram::pair().unwrap();
        assert!(core
            .attach_fd(system.as_fd(), 1500, "Android", "", false)
            .is_err());
        system.set_nonblocking(true).unwrap();
        app.set_read_timeout(Some(WAIT)).unwrap();
        let session = core
            .attach_fd(system.as_fd(), 1500, "Android", "", false)
            .unwrap();
        drop(system);
        let mut q = Packet::new_query(i);
        q.questions.push(Question::new(
            Name::new("test.invalid").unwrap(),
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        ));
        let packet = frame("10.73.0.2", 53, &q.build_bytes_vec().unwrap(), None);
        app.send(&packet[5..]).unwrap();
        let mut buf = [0; 1600];
        let n = app.recv(&mut buf).unwrap();
        let a = Packet::parse(&buf[28..n]).unwrap();
        assert_eq!(a.id(), i);
        assert_eq!(a.answers.len(), 1);
        assert!(session.active());
        drop(session);
    }
}

#[test]
fn cancellation_wakes_a_blocking_consumer() {
    let core = Core::start(r#"{"version":1,"rules":"MATCH,REJECT"}"#).unwrap();
    let t = std::sync::Arc::new(core.tunnel(1500, "", "", "", false).unwrap());
    let rx = t.clone();
    let reader = thread::spawn(move || rx.read(&mut [0; 2048], Duration::MAX));
    t.cancel();
    assert_eq!(
        reader.join().unwrap().unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[test]
fn tunnel_owner_policy_and_destination_limits() {
    extern "C" fn policy(
        proto: i32,
        _: *const u8,
        sport: u16,
        _: *const u8,
        _: u16,
        width: usize,
    ) -> i32 {
        if proto == 17 && sport == 31415 && width == 4 {
            1
        } else {
            -1
        }
    }
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let data = frame(
        "127.0.0.1",
        sink.local_addr().unwrap().port(),
        b"probe",
        None,
    );
    let core = Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
    let t = core.tunnel(1500, "", "", "", false).unwrap();
    core.set_owner_hook(Some(policy)).unwrap();
    let mut buf = [0; 10];
    t.inject(&data).unwrap();
    assert!(sink.recv_from(&mut buf).is_err());
    core.set_owner_hook(None).unwrap();
    core.apply(
        r#"{"version":1,"rules":"MATCH,DIRECT","strictDestinations":{"cidrs":["127.0.0.0/08"]}}"#,
    )
    .unwrap();
    t.inject(&data).unwrap();
    assert!(sink.recv_from(&mut buf).is_err());
    core.apply(r#"{"version":1,"rules":"MATCH,DIRECT"}"#)
        .unwrap();
    t.inject(&data).unwrap();
    assert_eq!(sink.recv_from(&mut buf).unwrap().0, 5);
}

#[test]
fn full_udp_port_table_is_reusable_after_network_change_and_reload() {
    let config = r#"{"version":1,"dns":{"tunServers":["198.18.0.2"],"fakeIpRange":"198.18.0.1/16"},"rules":"MATCH,DIRECT"}"#;
    let core = Core::start(config).unwrap();
    let tunnel = core.tunnel(1500, "", "", "", false).unwrap();
    let receivers: Vec<_> = (0..257)
        .map(|_| {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_read_timeout(Some(WAIT)).unwrap();
            socket
        })
        .collect();
    let check = |index: usize, phase: u8| {
        let socket = &receivers[index];
        let port = socket.local_addr().unwrap().port();
        let data = [phase, index as u8];
        tunnel
            .inject(&frame("127.0.0.1", port, &data, None))
            .unwrap();
        let mut buf = [0; 8];
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], data);
        socket.send_to(&data, peer).unwrap();
        assert_eq!(&receive(&tunnel)[0][28..], data);
    };
    for i in 0..256 {
        check(i, 0);
    }
    // DNS still needs a socket when 256 distinct ordinary ports are bound.
    // It must not evict any of those existing flows to make space.
    let mut query = Packet::new_query(123);
    query.questions.push(Question::new(
        Name::new("full.test").unwrap(),
        TYPE::A.into(),
        CLASS::IN.into(),
        false,
    ));
    let dns = frame("198.18.0.2", 53, &query.build_bytes_vec().unwrap(), None);
    tunnel.inject(&dns).unwrap();
    let response = receive(&tunnel);
    let answer = Packet::parse(&response[0][28..]).unwrap();
    assert_eq!(answer.id(), 123);
    assert_eq!(answer.answers.len(), 1);
    tunnel
        .inject(&frame(
            "127.0.0.1",
            receivers[256].local_addr().unwrap().port(),
            b"full",
            None,
        ))
        .unwrap();
    check(0, 3);
    check(255, 4);
    let stats: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(stats["traffic"]["tunUdpPortFull"], 1);
    assert_eq!(stats["traffic"]["tunUdpFlowFull"], 0);
    core.clear_cache(true);
    tunnel.inject(&dns).unwrap();
    assert_eq!(Packet::parse(&receive(&tunnel)[0][28..]).unwrap().id(), 123);
    for i in (1..=256).rev() {
        check(i, 1);
    }
    core.apply(config).unwrap();
    check(0, 2);
}

#[test]
fn dns_source_port_rotation_does_not_starve_udp() {
    let core = Core::start(r#"{"version":1,"dns":{"tunServers":["198.18.0.2"],"fakeIpRange":"198.18.0.1/16"},"rules":"MATCH,DIRECT"}"#).unwrap();
    let tunnel = core.tunnel(4064, "", "", "", false).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_read_timeout(Some(WAIT)).unwrap();
    let mut buf = [0; 8192];
    for i in 0..256u16 {
        let mut query = Packet::new_query(i);
        query.questions.push(Question::new(
            Name::new("video.test").unwrap(),
            TYPE::A.into(),
            CLASS::IN.into(),
            false,
        ));
        let mut input = frame("198.18.0.2", 53, &query.build_bytes_vec().unwrap(), None);
        let src = 34000 + i;
        let mut udp = UdpPacket::new_unchecked(&mut input[25..]);
        udp.set_src_port(src);
        udp.fill_checksum(&IpAddress::v4(10, 1, 0, 9), &IpAddress::v4(198, 18, 0, 2));
        assert_eq!(tunnel.inject(&input).unwrap(), 1);
        let n = tunnel.read(&mut buf, WAIT).unwrap();
        assert!(n > 33, "no DNS reply at query {}", i + 1);
        let reply = UdpPacket::new_checked(&buf[25..n]).unwrap();
        assert_eq!(reply.dst_port(), src);
        assert_eq!(Packet::parse(reply.payload()).unwrap().id(), i);
    }
    let port = sink.local_addr().unwrap().port();
    tunnel
        .inject(&frame("127.0.0.1", port, b"first", None))
        .unwrap();
    let (n, peer) = sink.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"first");
    sink.send_to(b"reply", peer).unwrap();
    assert_eq!(&receive(&tunnel)[0][28..], b"reply");
    let status: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(status["traffic"]["dnsQueries"], 256);
    assert_eq!(status["traffic"]["tunDnsBusy"], 0);
    assert_eq!(status["traffic"]["tunUdpFull"], 0);
}

// Exercise the raw TUN path (not ar_core_open_tcp). Keep real peers open,
// then finish one connection cleanly and retry the pending client immediately.
#[test]
fn tcp_at_capacity_keeps_established_flows_and_reuses_closed_slot() {
    use std::net::Shutdown;
    use std::time::Instant;
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let port = origin.local_addr().unwrap().port();
    let core = Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
    let tunnel = core.tunnel(4064, "", "", "", false).unwrap();
    let send = |src, seq, ack, fin, data: &[u8]| {
        let mut input = frame("127.0.0.1", port, data, Some((seq, ack)));
        let mut packet = TcpPacket::new_unchecked(&mut input[25..]);
        packet.set_src_port(src);
        packet.set_fin(fin);
        packet.fill_checksum(&IpAddress::v4(10, 1, 0, 9), &IpAddress::v4(127, 0, 0, 1));
        assert_eq!(tunnel.inject(&input).unwrap(), 1);
    };
    let connect = |src| {
        send(src, 7, None, false, b"");
        let reply = receive(&tunnel);
        let syn = TcpPacket::new_checked(&reply[0][20..]).unwrap();
        assert_eq!(syn.dst_port(), src);
        assert!(syn.syn() && syn.ack());
        let ack = syn.seq_number().0.wrapping_add(1);
        send(src, 8, Some(ack), false, b"");
        let deadline = Instant::now() + WAIT;
        loop {
            match origin.accept() {
                Ok((peer, _)) => {
                    peer.set_nonblocking(false).unwrap();
                    peer.set_read_timeout(Some(WAIT)).unwrap();
                    break (peer, ack);
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(e) => panic!("failed to accept local peer: {e}"),
            }
        }
    };
    let mut peers: Vec<_> = (35000..35256).map(connect).collect();
    let drops = || {
        let status: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
        status["traffic"]["tunTcpFull"].as_u64().unwrap()
    };
    assert_eq!(drops(), 0);
    send(35256, 7, None, false, b"");
    assert_eq!(
        tunnel
            .read(&mut [0; 8192], Duration::from_millis(100))
            .unwrap(),
        0
    );
    assert_eq!(drops(), 1);
    let (peer, ack) = &mut peers[0];
    send(35000, 8, Some(*ack), true, b"");
    assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    peer.shutdown(Shutdown::Write).unwrap();
    let mut finished = false;
    for _ in 0..3 {
        for reply in receive(&tunnel) {
            let packet = TcpPacket::new_checked(&reply[20..]).unwrap();
            assert_eq!(packet.dst_port(), 35000);
            if packet.fin() {
                send(
                    35000,
                    9,
                    Some(packet.seq_number().0.wrapping_add(1)),
                    false,
                    b"",
                );
                finished = true;
            }
        }
        if finished {
            break;
        }
    }
    assert!(finished);
    peers.push(connect(35256));
    for i in [1, 255, 256] {
        let (peer, ack) = &mut peers[i];
        send(35000 + i as u16, 8, Some(*ack), false, b"ok");
        let mut buf = [0; 2];
        peer.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ok");
    }
    assert_eq!(drops(), 1);
}

#[test]
fn rejected_udp_does_not_hold_ports_or_sessions() {
    let core = Core::start(r#"{"version":1,"rules":"MATCH,REJECT"}"#).unwrap();
    let t = core.tunnel(1500, "", "", "", false).unwrap();
    for chunk in 0..6 {
        let mut batch = Vec::new();
        for i in 0..50 {
            batch.extend(frame("127.0.0.1", 40000 + 50 * chunk + i, b"denied", None));
        }
        t.inject(&batch).unwrap();
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let stats: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
            let m = &stats["traffic"];
            if m["tunUdpFailed"] == 50 * (chunk + 1) {
                assert_eq!(m["tunUdpCurrent"], 0);
                assert_eq!(m["tunUdpPorts"], 0);
                assert_eq!(m["tunUdpFull"], 0);
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
    }
}

#[test]
fn half_open_limit_and_pressure_recovery() {
    let core = Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
    let t = core.tunnel(1500, "", "", "", false).unwrap();
    let syn = |port| {
        t.inject(&frame("127.0.0.1", port, b"", Some((3, None))))
            .unwrap();
    };
    let mut buf = [0; 2000];
    core.tunnel_pressure(2);
    for i in 0..16 {
        syn(30000 + i);
        assert!(t.read(&mut buf, WAIT).unwrap() > 0);
    }
    syn(30016);
    assert_eq!(t.read(&mut buf, Duration::from_millis(40)).unwrap(), 0);
    core.tunnel_pressure(0);
    for i in 16..96 {
        syn(30000 + i);
        assert!(t.read(&mut buf, WAIT).unwrap() > 0);
    }
    syn(30096);
    assert_eq!(t.read(&mut buf, Duration::from_millis(40)).unwrap(), 0);
    let stats: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    let m = &stats["traffic"];
    assert_eq!(m["tunTcpHalfOpen"], 96);
    assert_eq!(m["tunTcpHalfFull"], 2);
    assert_eq!(m["tunPressureDrops"], 1);
    assert_eq!(m["tunPressure"], 0);
}
