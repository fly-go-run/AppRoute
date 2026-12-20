#![cfg(feature = "proxy")]
use approute_rust::Core;
use serde_json::{json, Value};
use simple_dns::{
    rdata::RData, Name, Packet, PacketFlag, Question, ResourceRecord, CLASS, RCODE, TYPE,
};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    thread,
    time::Duration,
};
const WAIT: Duration = Duration::from_secs(3);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
fn question(id: u16, host: &str, kind: TYPE) -> Vec<u8> {
    let mut q = Packet::new_query(id);
    q.questions.push(Question::new(
        Name::new(host).unwrap(),
        kind.into(),
        CLASS::IN.into(),
        false,
    ));
    q.build_bytes_vec().unwrap()
}
fn udp() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s
}
fn query(port: u16, q: &[u8]) -> Vec<u8> {
    let s = udp();
    s.connect(("127.0.0.1", port)).unwrap();
    s.send(q).unwrap();
    let mut buf = [0; 4096];
    let n = s.recv(&mut buf).unwrap();
    buf[..n].to_vec()
}
fn address(data: &[u8]) -> [u8; 4] {
    let p = Packet::parse(data).unwrap();
    assert!(p.has_flags(PacketFlag::RESPONSE));
    match &p.answers[0].rdata {
        RData::A(v) => v.address.to_be_bytes(),
        _ => panic!("missing A"),
    }
}
fn read<const N: usize>(s: &mut TcpStream) -> [u8; N] {
    let mut buf = [0; N];
    s.read_exact(&mut buf).unwrap();
    buf
}
fn socks(port: u16, ip: [u8; 4], dest: u16, expected: u8) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read::<2>(&mut s), [5, 0]);
    let mut msg = vec![5, 1, 0, 1];
    msg.extend(ip);
    msg.extend(dest.to_be_bytes());
    s.write_all(&msg).unwrap();
    assert_eq!(read::<10>(&mut s)[1], expected);
    s
}
fn config(dns: u16, port: u16) -> Value {
    json!({"version":1,"mixedPort":port,"rules":"MATCH,REJECT","dns":{"listenPort":dns,"fakeIpRange":"198.18.0.1/16","tunServers":["198.18.0.2"],"hosts":{"local.test":"127.0.0.1"},"fakeIpFilter":["excluded.test"]}})
}

/// RR2: `dns.gateway.listen` alone is where the resolver listens; the
/// address and the gateway mode are fixed until a restart.
#[test]
fn gateway_listen_is_the_listener_and_needs_a_restart_to_change() {
    let dns = free_port();
    let mut c = json!({"version":1,"rules":"MATCH,REJECT","dns":{"hosts":{"local.test":"127.0.0.1"},
        "gateway":{"listen":format!("127.0.0.1:{dns}"),"blockHttpsSvcb":true,"remoteDoh":[]}}});
    let mut conflict = c.clone();
    conflict["dns"]["listenPort"] = json!(dns + 1);
    let err = Core::start(&conflict.to_string()).err().unwrap();
    assert!(err.contains("listenPort"), "{err}");
    let core = Core::start(&c.to_string()).unwrap();
    assert_eq!(
        core.dns_listen(),
        Some(format!("127.0.0.1:{dns}").parse().unwrap())
    );
    let status: Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(status["dnsPort"], json!(dns));
    let get = || address(&query(dns, &question(7, "local.test", TYPE::A)));
    assert_eq!(get(), [127, 0, 0, 1]);
    // The same port stated twice is one address.
    c["dns"]["listenPort"] = json!(dns);
    core.apply(&c.to_string()).unwrap();
    // Another address on the same port, or the same address without the
    // gateway mode, would leave the bound socket serving the old way.
    let mut moved = c.clone();
    moved["dns"]["gateway"]["listen"] = json!(format!("0.0.0.0:{dns}"));
    let mut plain = c.clone();
    plain["dns"].as_object_mut().unwrap().remove("gateway");
    for next in [moved, plain] {
        let err = core.apply(&next.to_string()).unwrap_err();
        assert!(err.contains("restart required"), "{err}");
    }
    assert_eq!(get(), [127, 0, 0, 1]);
}

#[test]
fn fake_pool_filter_hot_reload_and_tcp_dns() {
    let (dns, port) = (free_port(), free_port());
    let mut c = config(dns, port);
    let core = Core::start(&c.to_string()).unwrap();
    let get = |name| query(dns, &question(19, name, TYPE::A));
    assert_eq!(address(&get("fOO.test")), [198, 18, 0, 4]);
    assert_eq!(address(&get("local.test")), [127, 0, 0, 1]);
    assert_eq!(
        Packet::parse(&get("a.excluded.test")).unwrap().rcode(),
        RCODE::Refused
    );
    assert!(
        Packet::parse(&query(dns, &question(1, "foo.test", TYPE::AAAA)))
            .unwrap()
            .answers
            .is_empty()
    );
    c["rules"] = json!("MATCH,DIRECT");
    core.apply(&c.to_string()).unwrap();
    assert_eq!(address(&get("other.test")), [198, 18, 0, 5]);
    assert_eq!(address(&get("foo.test")), [198, 18, 0, 4]);
    c["dns"]["fakeIpRange"] = json!("198.19.0.1/16");
    assert!(core.apply(&c.to_string()).is_err());
    socks(port, [198, 18, 0, 88], 443, 2);
    for mut s in [
        TcpStream::connect(("127.0.0.1", dns)).unwrap(),
        socks(port, [198, 18, 0, 2], 53, 0),
    ] {
        s.set_read_timeout(Some(WAIT)).unwrap();
        for i in 0..2 {
            let q = question(i, "foo.test", TYPE::A);
            s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
            s.write_all(&q).unwrap();
            let mut answer = vec![0; u16::from_be_bytes(read(&mut s)) as usize];
            s.read_exact(&mut answer).unwrap();
            assert_eq!(address(&answer), [198, 18, 0, 4]);
            assert_eq!(Packet::parse(&answer).unwrap().id(), i)
        }
    }
}

#[test]
fn fake_ip_becomes_domain_on_tcp_and_udp() {
    let node = TcpListener::bind("127.0.0.1:0").unwrap();
    let (dns, port) = (free_port(), free_port());
    let mut c = config(dns, port);
    c["nodes"] = json!([{"name":"n","type":"socks5","server":"127.0.0.1","port":node.local_addr().unwrap().port()}]);
    c["rules"] = json!("DOMAIN,foo.test,n\nMATCH,REJECT");
    let _core = Core::start(&c.to_string()).unwrap();
    let ip = address(&query(dns, &question(88, "foo.test", TYPE::A)));
    let upstream = thread::spawn(move || {
        for cmd in [1, 3] {
            let mut s = node.accept().unwrap().0;
            s.set_read_timeout(Some(WAIT)).unwrap();
            assert_eq!(read::<3>(&mut s), [5, 1, 0]);
            s.write_all(&[5, 0]).unwrap();
            assert_eq!(read::<3>(&mut s), [5, cmd, 0]);
            let mut target = vec![3, 8];
            target.extend(b"foo.test");
            target.extend(443u16.to_be_bytes());
            if cmd == 1 {
                assert_eq!(read::<12>(&mut s).as_slice(), target);
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0, 42]).unwrap();
            } else {
                assert_eq!(read::<7>(&mut s), [1, 0, 0, 0, 0, 0, 0]);
                let u = udp();
                let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
                reply.extend(u.local_addr().unwrap().port().to_be_bytes());
                s.write_all(&reply).unwrap();
                let mut buf = [0; 128];
                let (n, from) = u.recv_from(&mut buf).unwrap();
                target.extend(b"ping");
                assert_eq!(&buf[3..n], target);
                u.send_to(&[0, 0, 0, 1, 192, 0, 2, 1, 1, 187, 1, 2, 3], from)
                    .unwrap();
                assert_eq!(s.read(&mut [0]).unwrap(), 0);
            }
        }
    });
    assert_eq!(read::<1>(&mut socks(port, ip, 443, 0)), [42]);
    let ctl = socks_udp(port);
    let mut msg = vec![0, 0, 0, 1];
    msg.extend(ip);
    msg.extend(443u16.to_be_bytes());
    msg.extend(b"ping");
    ctl.1.send(&msg).unwrap();
    let mut buf = [0; 100];
    let n = ctl.1.recv(&mut buf).unwrap();
    assert_eq!(&buf[..10], &msg[..10]);
    assert_eq!(&buf[10..n], &[1, 2, 3]);
    drop(ctl);
    upstream.join().unwrap();
}

fn socks_udp(port: u16) -> (TcpStream, UdpSocket) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .unwrap();
    assert_eq!(read::<2>(&mut s), [5, 0]);
    let addr = read::<10>(&mut s);
    let u = udp();
    u.connect(("127.0.0.1", u16::from_be_bytes([addr[8], addr[9]])))
        .unwrap();
    (s, u)
}

#[test]
fn split_dns_retries_truncated_over_tcp_and_caches_with_fresh_id() {
    let u = udp();
    let server = u.local_addr().unwrap();
    let t = TcpListener::bind(server).unwrap();
    let dns = free_port();
    let cfg = json!({"version":1,"rules":"MATCH,REJECT","dns":{"listenPort":dns,"routes":{"test":"127.0.0.1:1","deep.test":server}}});
    let _core = Core::start(&cfg.to_string()).unwrap();
    let upstream = thread::spawn(move || {
        let mut buf = [0; 1024];
        let (n, client) = u.recv_from(&mut buf).unwrap();
        let mut p = Packet::parse(&buf[..n]).unwrap().into_reply();
        let id = p.id();
        p.set_id(id.wrapping_add(1));
        u.send_to(&p.build_bytes_vec().unwrap(), client).unwrap();
        p.set_id(id);
        p.set_flags(PacketFlag::TRUNCATION);
        u.send_to(&p.build_bytes_vec().unwrap(), client).unwrap();
        let mut s = t.accept().unwrap().0;
        s.set_read_timeout(Some(WAIT)).unwrap();
        assert_eq!(u16::from_be_bytes(read(&mut s)) as usize, n);
        let mut request = vec![0; n];
        s.read_exact(&mut request).unwrap();
        assert_eq!(request, &buf[..n]);
        p.remove_flags(PacketFlag::TRUNCATION);
        p.answers.push(ResourceRecord::new(
            p.questions[0].qname.clone(),
            CLASS::IN,
            120,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        ));
        let reply = p.build_bytes_vec_compressed().unwrap();
        s.write_all(&(reply.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&reply).unwrap();
    });
    for id in [9, 70] {
        let answer = query(dns, &question(id, "x.deep.test", TYPE::A));
        assert_eq!(address(&answer), [127, 0, 0, 1]);
        assert_eq!(Packet::parse(&answer).unwrap().id(), id);
    }
    upstream.join().unwrap();
}

#[test]
fn strict_dns_never_uses_or_reads_plaintext_cache() {
    let origin = udp();
    let dns = free_port();
    let port = free_port();
    let mut cfg = json!({"version":1,"mixedPort":port,"strict":true,"rules":"MATCH,DIRECT",
        "dns":{"listenPort":dns,"upstream":origin.local_addr().unwrap(),"tunServers":["198.18.0.2"]}});
    let core = Core::start(&cfg.to_string()).unwrap();
    let q = question(117, "secret.test", TYPE::A);
    let data = query(dns, &q);
    assert_eq!(Packet::parse(&data).unwrap().rcode(), RCODE::Refused);
    let (_ctl, client) = socks_udp(port);
    let mut msg = vec![0, 0, 0, 1, 198, 18, 0, 2, 0, 53];
    msg.extend(q);
    client.send(&msg).unwrap();
    let mut buf = [0; 1024];
    let n = client.recv(&mut buf).unwrap();
    assert_eq!(Packet::parse(&buf[10..n]).unwrap().rcode(), RCODE::Refused);
    origin
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(origin.recv_from(&mut buf).is_err());
    cfg["dns"]["secure"] =
        json!({"type":"doh","address":"127.0.0.1:9999","serverName":"dns.test","via":"DIRECT"});
    assert!(core.apply(&cfg.to_string()).is_err());
}

#[test]
fn lazy_ip_rules_pin_the_answer_and_respect_guards() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let dest = origin.local_addr().unwrap().port();
    let port = free_port();
    let mut cfg = json!({"version":1,"mixedPort":port,"rules":"RULE-SET,local,DIRECT\nMATCH,REJECT",
        "ruleSets":{"local":{"behavior":"ipcidr","payload":["127.0.0.0/8"]}},
        "dns":{"hosts":{"alias.test":"127.0.0.1"}}});
    let core = Core::start(&cfg.to_string()).unwrap();
    let request = || {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        assert_eq!(read::<2>(&mut s), [5, 0]);
        let mut payload = b"\x05\x01\x00\x03\x0aalias.test".to_vec();
        payload.extend(dest.to_be_bytes());
        s.write_all(&payload).unwrap();
        read::<10>(&mut s)[1]
    };
    assert_eq!(request(), 0);
    for rules in [
        "RULE-SET,local,DIRECT,no-resolve\nMATCH,REJECT",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\nMATCH,REJECT",
    ] {
        cfg["rules"] = json!(rules);
        core.apply(&cfg.to_string()).unwrap();
        assert_ne!(request(), 0);
    }
    cfg["rules"] = json!("AND,((NETWORK,TCP),(IP-CIDR,127.0.0.0/8)),DIRECT\nMATCH,REJECT");
    core.apply(&cfg.to_string()).unwrap();
    assert_eq!(request(), 0);
    for guard in [json!({"domains":["test"]}), json!({"cidrs":["127.0.0.1"]})] {
        cfg["strictDestinations"] = guard;
        core.apply(&cfg.to_string()).unwrap();
        assert_ne!(request(), 0);
    }
}

#[test]
fn protected_queries_do_not_reach_the_configured_plain_resolver() {
    let server = udp();
    server
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let dns = free_port();
    let cfg = json!({"version":1,"rules":"MATCH,DIRECT","strictDestinations":{"domains":["guard.test"]},
      "dns":{"listenPort":dns,"upstream":server.local_addr().unwrap().to_string()}});
    let _core = Core::start(&cfg.to_string()).unwrap();
    let bytes = query(dns, &question(1, "x.Guard.test", TYPE::A));
    assert_eq!(Packet::parse(&bytes).unwrap().rcode(), RCODE::Refused);
    assert!(server.recv_from(&mut [0; 512]).is_err());
}
