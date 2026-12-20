#![cfg(feature = "proxy")]

use approute_rust::Core;
use serde_json::json;
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    thread,
    time::Duration,
};

fn listener() -> (TcpListener, u16) {
    let s = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = s.local_addr().unwrap().port();
    (s, p)
}
fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s
}
fn config(port: u16, rules: &str) -> String {
    json!({"version":1,"mixedPort":port,"rules":rules}).to_string()
}
fn read<const N: usize>(s: &mut TcpStream) -> [u8; N] {
    let mut b = [0; N];
    s.read_exact(&mut b).unwrap();
    b
}
fn socks(port: u16, host: &str, dest: u16) -> (TcpStream, u8) {
    let mut s = connect(port);
    s.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read::<2>(&mut s), [5, 0]);
    s.write_all(&[5, 1, 0, 3, host.len() as u8]).unwrap();
    s.write_all(host.as_bytes()).unwrap();
    s.write_all(&dest.to_be_bytes()).unwrap();
    let code = read::<10>(&mut s)[1];
    (s, code)
}

#[test]
fn connect_early_data_eof_and_atomic_update() {
    let (target, dest) = listener();
    let port = listener().1;
    let cfg = config(port, "MATCH,DIRECT");
    let core = Core::start(&cfg).unwrap();
    assert!(Core::start(&cfg).is_err());
    assert!(core.apply(&config(port, "MATCH,missing")).is_err());
    assert!(core.apply(&config(0, "MATCH,REJECT")).is_err());
    let mut s = connect(port);
    write!(s, "CONNECT 127.0.0.1:{dest} HTTP/1.1\r\n\r\nping").unwrap();
    assert_eq!(
        &read::<39>(&mut s),
        b"HTTP/1.1 200 Connection Established\r\n\r\n"
    );
    core.apply(&config(port, "MATCH,REJECT")).unwrap();
    assert_eq!(socks(port, "127.0.0.1", dest).1, 2);
    let mut other = target.accept().unwrap().0;
    other
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut data = vec![];
    other.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"ping");
    other.write_all(b"pong").unwrap();
    assert_eq!(read::<4>(&mut s), *b"pong");
    drop(core);
    assert_eq!(s.read(&mut [0]).unwrap(), 0);
    assert!(Core::start(&cfg).is_ok());
}

#[test]
fn proxy_preserves_domain_and_auth() {
    let (proxy, p) = listener();
    let port = listener().1;
    let cfg = json!({"version":1,"mixedPort":port,"strict":true,
        "nodes":[{"name":"n","type":"socks5","server":"127.0.0.1","port":p,"username":"a","password":"b"}],
        "rules":"DOMAIN-SUFFIX,invalid,n\nMATCH,DIRECT"});
    let _core = Core::start(&cfg.to_string()).unwrap();
    let peer = thread::spawn(move || {
        let mut s = proxy.accept().unwrap().0;
        assert_eq!(read::<3>(&mut s), [5, 1, 2]);
        s.write_all(&[5, 2]).unwrap();
        assert_eq!(read::<5>(&mut s), [1, 1, b'a', 1, b'b']);
        s.write_all(&[1, 0]).unwrap();
        assert_eq!(read::<5>(&mut s), [5, 1, 0, 3, 9]);
        assert_eq!(read::<9>(&mut s), *b"x.invalid");
        assert_eq!(read::<2>(&mut s), 443u16.to_be_bytes());
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0, 99]).unwrap();
    });
    assert_eq!(socks(port, "notinvalid", 443).1, 2);
    let (mut s, code) = socks(port, "x.invalid", 443);
    assert_eq!(code, 0);
    assert_eq!(read::<1>(&mut s), [99]);
    peer.join().unwrap();
}

#[test]
fn http_node_early_bytes_and_no_direct_retry() {
    let (proxy, p) = listener();
    let (target, dest) = listener();
    let port = listener().1;
    let cfg = json!({"version":1,"mixedPort":port,
        "nodes":[{"name":"n","type":"http","server":"127.0.0.1","port":p}],
        "rules":"MATCH,n"});
    let _core = Core::start(&cfg.to_string()).unwrap();
    let peer = thread::spawn(move || {
        let mut s = proxy.accept().unwrap().0;
        let req = format!("CONNECT 127.0.0.1:{dest} HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\n\r\n");
        let mut buf = vec![0; req.len()];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(buf, req.as_bytes());
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
    });
    let (mut s, code) = socks(port, "127.0.0.1", dest);
    assert_eq!(code, 0);
    assert_eq!(read::<5>(&mut s), *b"hello");
    peer.join().unwrap();
    assert_eq!(socks(port, "127.0.0.1", dest).1, 5);
    target.set_nonblocking(true).unwrap();
    assert_eq!(
        target.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn malformed_or_unsupported_requests() {
    let port = listener().1;
    let _core = Core::start(&config(port, "MATCH,DIRECT")).unwrap();
    let mut s = connect(port);
    s.write_all(&[5, 1, 2]).unwrap();
    assert_eq!(read::<2>(&mut s), [5, 255]);
    let mut s = connect(port);
    s.write_all(b"GET http://example.invalid/ HTTP/1.1\r\n\r\n")
        .unwrap();
    assert_eq!(read::<12>(&mut s), *b"HTTP/1.1 405");
    assert_eq!(socks(port, "bad\r\nname", 443).1, 8);
    assert_eq!(socks(port, "127.0.0.1", 0).1, 8);
}

fn udp_client(port: u16) -> (TcpStream, std::net::UdpSocket) {
    let mut control = connect(port);
    control.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read::<2>(&mut control), [5, 0]);
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let reply = read::<10>(&mut control);
    assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .connect(("127.0.0.1", u16::from_be_bytes([reply[8], reply[9]])))
        .unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    (control, client)
}

#[test]
fn udp_is_bound_to_control_and_refreshes_routes() {
    use std::net::UdpSocket;
    let dst = UdpSocket::bind("127.0.0.1:0").unwrap();
    dst.set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let port = listener().1;
    let core = Core::start(&config(port, "MATCH,DIRECT")).unwrap();
    let (control, client) = udp_client(port);
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend(dst.local_addr().unwrap().port().to_be_bytes());
    packet.extend(b"hello");
    let mut buf = [0u8; 100];
    client.send(&[0, 0, 0, 3, 254]).unwrap();
    let mut frag = packet.clone();
    frag[2] = 1;
    client.send(&frag).unwrap();
    client.send(&packet).unwrap();
    let (n, a) = dst.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");
    dst.send_to(b"hello", a).unwrap();
    let n = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], packet.as_slice());
    core.apply(&config(port, "MATCH,REJECT")).unwrap();
    client.send(&packet).unwrap();
    assert!(dst.recv_from(&mut buf).is_err());
    core.apply(&config(port, "MATCH,DIRECT")).unwrap();
    client.send(&packet).unwrap();
    dst.recv_from(&mut buf).unwrap();
    drop(control);
    thread::sleep(Duration::from_millis(50));
    let _ = client.send(&packet);
    assert!(dst.recv_from(&mut buf).is_err());
}

#[test]
fn socks_pipeline_keeps_every_byte() {
    let (server, dst) = listener();
    let port = listener().1;
    let _core = Core::start(&config(port, "MATCH,DIRECT")).unwrap();
    let mut app = connect(port);
    let mut data = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
    data.extend(dst.to_be_bytes());
    data.extend([7; 2048]);
    app.write_all(&data).unwrap();
    assert_eq!(&read::<12>(&mut app)[..4], &[5, 0, 5, 0]);
    let mut peer = server.accept().unwrap().0;
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(read::<2048>(&mut peer), [7; 2048]);
}

#[test]
fn udp_replaces_idle_destinations_and_pins_sender() {
    use std::net::UdpSocket;
    let port = listener().1;
    let _core = Core::start(&config(port, "MATCH,DIRECT")).unwrap();
    let (_control, client) = udp_client(port);
    let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peers: Vec<_> = (0..36)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let mut buf = [0; 64];
    for (i, dst) in peers.iter().chain(peers.iter().take(1)).enumerate() {
        dst.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend(dst.local_addr().unwrap().port().to_be_bytes());
        if i == 1 {
            let mut forged = packet.clone();
            forged.push(255);
            stranger
                .send_to(&forged, client.peer_addr().unwrap())
                .unwrap();
        }
        packet.push(i as u8);
        client.send(&packet).unwrap();
        let (n, peer) = dst.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[i as u8]);
        dst.send_to(&buf[..n], peer).unwrap();
        let n = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], packet.as_slice());
    }
}

#[test]
fn udp_strict_and_unsupported_routes_never_dial_direct() {
    use std::net::UdpSocket;
    let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
    origin
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let (http, http_port) = listener();
    http.set_nonblocking(true).unwrap();
    let port = listener().1;
    let core = Core::start(&config(port, "MATCH,REJECT")).unwrap();
    let (_ctl, client) = udp_client(port);
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend(origin.local_addr().unwrap().port().to_be_bytes());
    packet.extend(b"strict");
    for target in ["DIRECT", "proxy"] {
        let cfg = json!({"version":1, "mixedPort":port, "strict":true,
            "nodes":[{"name":"proxy","type":"http","server":"127.0.0.1","port":http_port}],
            "rules":format!("MATCH,{target}")});
        core.apply(&cfg.to_string()).unwrap();
        client.send(&packet).unwrap();
        let err = origin.recv_from(&mut [0; 32]).unwrap_err();
        assert!(matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        assert_eq!(
            http.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    core.apply(&config(port, "MATCH,DIRECT")).unwrap();
    client.send(&packet).unwrap();
    let mut data = [0; 32];
    let (n, _) = origin.recv_from(&mut data).unwrap();
    assert_eq!(&data[..n], b"strict");
}

#[test]
fn invalid_ss_config_keeps_previous_rules_and_hides_credentials() {
    let port = listener().1;
    let core = Core::start(&config(port, "MATCH,REJECT")).unwrap();
    for (kind, cipher, username, password) in [
        ("ss", "aes-128-gcm", "", ""),
        ("ss", "unsupported", "", "test-secret"),
        ("ss", "aes-128-gcm", "unexpected", "test-secret"),
        ("http", "aes-256-gcm", "user", "test-secret"),
        ("socks5", "aes-128-gcm", "user", "test-secret"),
    ] {
        let cfg = json!({"version":1, "mixedPort":port,
            "nodes":[{"name":"proxy", "type":kind, "server":"127.0.0.1","port":1080,
                "username":username, "password":password, "cipher":cipher}],
            "rules":"MATCH,proxy"});
        let err = core.apply(&cfg.to_string()).unwrap_err();
        assert!(!err.contains("test-secret"));
        assert_eq!(socks(port, "127.0.0.1", 8080).1, 2);
    }
}

#[test]
fn udp_socks_auth_forwards_hostname_without_local_resolution() {
    use std::net::UdpSocket;
    let (proxy, upstream) = listener();
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    relay
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let port = listener().1;
    let cfg = json!({"version":1,"mixedPort":port,"strict":true,
        "nodes":[{"name":"n","type":"socks5","server":"127.0.0.1","port":upstream,"username":"a","password":"b"}],
        "rules":"DOMAIN-SUFFIX,invalid,n\nMATCH,REJECT"});
    let _core = Core::start(&cfg.to_string()).unwrap();
    let (control, client) = udp_client(port);
    let mut packet = vec![0, 0, 0, 3, 9];
    packet.extend(b"x.invalid");
    packet.extend(53u16.to_be_bytes());
    packet.extend(b"message");
    client.send(&packet).unwrap();
    let mut s = proxy.accept().unwrap().0;
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(read::<3>(&mut s), [5, 1, 2]);
    s.write_all(&[5, 2]).unwrap();
    assert_eq!(read::<5>(&mut s), [1, 1, b'a', 1, b'b']);
    s.write_all(&[1, 0]).unwrap();
    assert_eq!(read::<10>(&mut s), [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0];
    reply.extend(relay.local_addr().unwrap().port().to_be_bytes());
    s.write_all(&reply).unwrap();
    let mut buf = [0; 128];
    let (n, src) = relay.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], packet.as_slice());
    relay.send_to(&buf[..n], src).unwrap();
    let n = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], packet.as_slice());
    drop(control);
    assert_eq!(s.read(&mut [0]).unwrap(), 0);
}

#[test]
fn socks_success_waits_for_upstream_confirmation() {
    let (proxy, upstream) = listener();
    let port = listener().1;
    let cfg = json!({"version":1, "mixedPort":port, "strict":true,
        "nodes":[{"type":"socks5","name":"test","server":"127.0.0.1","port":upstream}],
        "rules":"MATCH,test"});
    let _core = Core::start(&cfg.to_string()).unwrap();
    let mut app = connect(port);
    app.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read::<2>(&mut app), [5, 0]);
    let request = [5, 1, 0, 1, 127, 0, 0, 1, 31, 144];
    app.write_all(&request).unwrap();
    let mut node = proxy.accept().unwrap().0;
    node.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(read::<3>(&mut node), [5, 1, 0]);
    node.write_all(&[5, 0]).unwrap();
    assert_eq!(read::<10>(&mut node), request);
    app.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(matches!(
        app.peek(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    node.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    app.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(read::<10>(&mut app)[1], 5);
}

#[test]
fn manual_selection_reaches_nested_group_and_counts_plaintext() {
    let (origin, dest) = listener();
    let port = listener().1;
    let core=Core::start(&json!({"version":1,"mixedPort":port,"groups":[
        {"name":"top","type":"select","initial":"pick","members":["pick"]},
        {"name":"pick","type":"select","initial":"REJECT","members":["DIRECT","REJECT"]}],"rules":"MATCH,top"}).to_string()).unwrap();
    assert_eq!(socks(port, "127.0.0.1", dest).1, 2);
    assert!(core.select("pick", "missing").is_err());
    core.select("pick", "DIRECT").unwrap();
    let (mut client, code) = socks(port, "127.0.0.1", dest);
    assert_eq!(code, 0);
    let mut peer = origin.accept().unwrap().0;
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    client.write_all(b"abc").unwrap();
    assert_eq!(&read::<3>(&mut peer), b"abc");
    peer.write_all(b"ok").unwrap();
    assert_eq!(&read::<2>(&mut client), b"ok");
    core.select("pick", "REJECT").unwrap();
    assert_eq!(socks(port, "127.0.0.1", dest).1, 2);
    let state: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(state["traffic"]["tcpUploadBytes"], 3);
    assert_eq!(state["traffic"]["tcpDownloadBytes"], 2);
    assert_eq!(state["traffic"]["directBytes"], 5);
    assert_eq!(state["traffic"]["proxyBytes"], 0);
    assert_eq!(state["activeTCP"], 1);
    assert_eq!(state["traffic"]["rejectedRoutes"], 2);
}

#[test]
fn health_checks_use_proxy_and_avoid_bad_node() {
    for kind in ["fallback", "url-test"] {
        let (good, live) = listener();
        let bad = listener().1;
        let cfg = json!({"version":1,"nodes":[
            {"name":"bad","type":"http","server":"127.0.0.1","port":bad,"username":"test","password":"do-not-print"},
            {"name":"good","type":"http","server":"127.0.0.1","port":live}],
            "groups":[{"name":"auto","type":kind,"members":["bad","good"],"url":"http://health.invalid/ping","interval":60}],"rules":"MATCH,auto"});
        let core = Core::start(&cfg.to_string()).unwrap();
        assert!(core.select("auto", "bad").is_err());
        let mut s = good.accept().unwrap().0;
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(read::<1>(&mut s)[0])
        }
        assert!(header.starts_with(b"CONNECT health.invalid:80 HTTP/1.1"));
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        header.clear();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(read::<1>(&mut s)[0])
        }
        assert!(header.starts_with(b"GET /ping HTTP/1.1"));
        s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        loop {
            let text = core.status().unwrap();
            assert!(!text.contains("do-not-print"));
            let summary: serde_json::Value = serde_json::from_str(&text).unwrap();
            let g = &summary["groups"][0];
            if g["selected"] == "good" {
                assert!(g["members"][0]["delayMs"].is_null());
                assert!(g["members"][1]["delayMs"].is_number());
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "health check timed out"
            );
            thread::sleep(Duration::from_millis(15));
        }
    }
}

#[test]
fn manual_probes_outlive_core_and_never_dial_direct() {
    let (origin, port) = listener();
    let config = json!({"version":1,"dns":{"hosts":{"node.invalid":"127.0.0.1"},"fakeIpRange":"198.18.0.1/16"},"nodes":[{"type":"http","server":"node.invalid","port":port,"name":"probe"}],"rules":"MATCH,REJECT"});
    let core = Core::start(&config.to_string()).unwrap();
    let snapshot = core.probe("probe").unwrap();
    assert!(core.probe("DIRECT").is_none());
    drop(core);
    let link = approute_rust::Probe::from_link(&format!("http://127.0.0.1:{port}#probe")).unwrap();
    assert!(approute_rust::Probe::from_link("file:///bad").is_none());
    for probe in [snapshot, link] {
        let handle = thread::spawn(move || probe.run("http://health.invalid/path"));
        let mut peer = origin.accept().unwrap().0;
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        for (prefix, reply) in [
            ("CONNECT health.invalid:80 ", "HTTP/1.1 200 OK\r\n\r\n"),
            ("GET /path ", "HTTP/1.1 204 No Content\r\n\r\n"),
        ] {
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(read::<1>(&mut peer)[0]);
            }
            assert!(header.starts_with(prefix.as_bytes()));
            peer.write_all(reply.as_bytes()).unwrap();
        }
        assert!(handle.join().unwrap().unwrap() > 0);
    }
}
