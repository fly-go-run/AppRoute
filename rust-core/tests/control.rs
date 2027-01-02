#![cfg(feature = "proxy")]
use rabbo_rust::Core;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    time::Duration,
};

fn rpc(c: &Core, v: Value) -> Value {
    serde_json::from_str(&c.control(&v.to_string()).unwrap()).unwrap()
}

#[test]
fn connections_history_and_cancel() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let c = Core::start(&json!({"version":1,"mixedPort":port,"rules":"MATCH,DIRECT"}).to_string())
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap().port();
    let connect = |op: u8| {
        let target = if op == 3 { 0 } else { target };
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        s.read_exact(&mut [0; 2]).unwrap();
        s.write_all(&[5, op, 0, 1, 127, 0, 0, 1, (target >> 8) as u8, target as u8])
            .unwrap();
        let mut reply = [0; 10];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(reply[1], 0);
        (s, u16::from_be_bytes([reply[8], reply[9]]))
    };
    let (mut s, _) = connect(1);
    let (mut remote, _) = listener.accept().unwrap();
    s.write_all(b"payload").unwrap();
    remote.read_exact(&mut [0; 7]).unwrap();
    let (control, relay) = connect(3);
    let udp = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let p = udp.local_addr().unwrap().port();
    let header = [0, 0, 0, 1, 127, 0, 0, 1, (p >> 8) as u8, p as u8, 42];
    udp.send_to(&header, ("127.0.0.1", relay)).unwrap();
    let (_, addr) = udp.recv_from(&mut [0; 10]).unwrap();
    udp.send_to(b"b", addr).unwrap();
    udp.recv_from(&mut [0; 16]).unwrap();
    let list = rpc(&c, json!({"op":"connections"}));
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(list[0]["network"], "udp");
    assert_eq!(list[0]["up"], 1);
    assert_eq!(list[1]["rule"], "Match");
    assert_eq!(list[1]["up"], 7);
    assert_eq!(
        rpc(&c, json!({"op":"close","id":list[1]["id"]}))["closed"],
        1
    );
    assert_eq!(s.read(&mut [0; 1]).unwrap(), 0);
    assert_eq!(rpc(&c, json!({"op":"closeAll"}))["closed"], 1);
    for _ in 0..100 {
        if rpc(&c, json!({"op":"connections"})) == json!([]) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let history = rpc(&c, json!({"op":"history"}));
    assert!(history
        .as_array()
        .unwrap()
        .iter()
        .all(|v| v["end"] != 0 && v["failure"] == "cancelled"));
    rpc(&c, json!({"op":"clearHistory"}));
    assert_eq!(rpc(&c, json!({"op":"history"})), json!([]));
    assert!(c.control(r#"{"op":"close"}"#).is_err());
    drop(control);
}

#[test]
fn chain_validation_and_preview() {
    let a = json!({"name":"A","server":"127.0.0.1","port":12345,"type":"socks5"});
    let b = json!({"name":"B","server":"127.0.0.1","port":12346,"type":"trojan","password":"secret-123"});
    let mut cfg =
        json!({"version":1,"nodes":[a,b],"chains":[{"node":"B","via":"A"}],"rules":"MATCH,B"});
    let c = Core::start(&cfg.to_string()).unwrap();
    let req = json!({"op":"preview","host":"example.test","port":443,"network":"udp"});
    assert_eq!(rpc(&c, req.clone())["candidateChain"], json!(["A", "B"]));
    assert!(!c.status().unwrap().contains("secret-123"));
    cfg["chains"][0]["via"] = json!("missing");
    c.apply(&cfg.to_string()).unwrap();
    assert_eq!(rpc(&c, req)["outcome"], "reject");
    for bad in [
        json!([{"node":"B","via":"A"},{"node":"A","via":"B"}]),
        json!([{"node":"B","via":"DIRECT"}]),
        json!([{"node":"B","via":"B"}]),
    ] {
        cfg["chains"] = bad;
        assert!(c.apply(&cfg.to_string()).is_err());
    }
    cfg["chains"] = json!([{"node":"B","via":"A"}]);
    cfg["nodes"][1]["type"] = json!("hysteria2");
    assert!(c.apply(&cfg.to_string()).is_err());
}

#[test]
fn local_controller_auth_and_compatibility() {
    let cfg = json!({"version":1,"nodes":[{"name":"fixture","type":"trojan","server":"hidden.test","port":443,"password":"not-public"}],
        "groups":[{"name":"组","type":"select","initial":"DIRECT","members":["DIRECT","fixture"]}],"rules":"MATCH,组"});
    let core = Core::start(&cfg.to_string()).unwrap();
    assert!(core.listen(0, "").is_err());
    let port = core.listen(0, "local-secret").unwrap();
    let fetch = |method: &str, path: &str, key: &str, body: &str| {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(s,"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {key}\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        assert!(
            !raw.contains("hidden.test")
                && !raw.contains("local-secret")
                && !raw.contains("not-public")
        );
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        (
            head[9..12].to_string(),
            serde_json::from_str::<Value>(body).unwrap_or(Value::Null),
        )
    };
    assert_eq!(
        fetch("GET", "/proxies?token=local-secret", "wrong", "").0,
        "401"
    );
    for path in [
        "/proxies",
        "/version",
        "/status",
        "/metrics",
        "/connections",
        "/traffic/summary",
        "/providers/rules",
    ] {
        assert_eq!(fetch("GET", path, "local-secret", "").0, "200");
    }
    assert_eq!(
        fetch(
            "PUT",
            "/proxies/%E7%BB%84",
            "local-secret",
            r#"{"name":"fixture"}"#
        )
        .0,
        "204"
    );
    assert_eq!(
        fetch("GET", "/proxies/%E7%BB%84", "local-secret", "").1["now"],
        "fixture"
    );
    assert_eq!(
        fetch(
            "POST",
            "/preview",
            "local-secret",
            r#"{"host":"local.test"}"#
        )
        .1["candidateChain"],
        json!(["fixture"])
    );
    let list = || fetch("GET", "/proxies", "local-secret", "").1;
    let before = list();
    let id = before["proxies"]["fixture"]["probeID"].as_u64().unwrap();
    core.apply(&cfg.to_string()).unwrap();
    assert_eq!(list()["proxies"]["fixture"]["probeID"], id);
    rpc(&core, json!({"op":"network", "online":true, "change":0}));
    assert_eq!(list()["probePath"], before["probePath"]);
    rpc(&core, json!({"op":"network", "online":true, "change":3}));
    assert_ne!(list()["probePath"], before["probePath"]);
    let mut replacement = cfg.clone();
    replacement["nodes"][0]["port"] = json!(8443);
    core.apply(&replacement.to_string()).unwrap();
    assert_ne!(list()["proxies"]["fixture"]["probeID"], id);

    // Hold a probe across a network switch. A late failure cannot overwrite
    // the new network's history. Both attempts stay on loopback.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    replacement["nodes"][0] = json!({"name":"fixture","type":"http","server":"127.0.0.1",
                                     "port":listener.local_addr().unwrap().port()});
    core.apply(&replacement.to_string()).unwrap();
    let late = core.probe("fixture").unwrap();
    rpc(&core, json!({"op":"network", "online":true, "change":3}));
    let worker = std::thread::spawn(move || {
        for _ in 0..2 {
            drop(listener.accept().unwrap());
        }
    });
    let url = "http://127.0.0.1/test";
    assert!(core.probe("fixture").unwrap().run(url).is_err());
    let current = list();
    let sample = &current["proxies"]["fixture"]["history"][0];
    assert_eq!(sample["path"], current["probePath"]);
    assert!(late.run(url).is_err());
    worker.join().unwrap();
    assert_eq!(list()["proxies"]["fixture"]["history"][0], *sample);
    assert_eq!(
        fetch("DELETE", "/connections/42", "local-secret", "").0,
        "404"
    );
}

#[test]
fn an_entry_on_another_server_drops_only_its_landings_measurements() {
    let node = |name: &str, kind: &str, server: &str| {
        let mut n = json!({"name":name,"type":kind,"server":server,"port":9});
        if kind == "trojan" {
            n["password"] = json!("secret-123");
        }
        n
    };
    let config = |entry: &str, spare: &str| {
        json!({"version":1,"nodes":[
                node("entry", "socks5", entry), node("spare", "socks5", spare),
                node("landing", "trojan", "127.0.0.1"), node("behind-group", "trojan", "127.0.0.1"),
                node("other", "socks5", "127.0.0.1")],
            "groups":[{"name":"auto","type":"fallback","members":["entry","spare"],"url":"http://127.0.0.1/","interval":3600}],
            "chains":[{"node":"landing","via":"entry"},{"node":"behind-group","via":"auto"}],
            "rules":"MATCH,landing"})
        .to_string()
    };
    let core = Core::start(&config("127.0.0.1", "127.0.0.1")).unwrap();
    let port = core.listen(0, "fixture").unwrap();
    let ids = || {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(
            b"GET /proxies HTTP/1.1\r\nAuthorization: Bearer fixture\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let body: Value = serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap();
        ["entry", "landing", "behind-group", "other"]
            .map(|name| body["proxies"][name]["probeID"].as_u64().unwrap())
    };
    let first = ids();
    core.apply(&config("127.0.0.1", "127.0.0.1")).unwrap();
    assert_eq!(ids(), first, "nothing changed");
    core.apply(&config("127.0.0.1", "127.0.0.2")).unwrap();
    assert_eq!(ids(), first, "a member the entry group does not use");
    core.apply(&config("127.0.0.3", "127.0.0.2")).unwrap();
    let moved = ids();
    assert_ne!(moved[0], first[0]);
    assert_ne!(moved[1], first[1], "the landing behind the moved entry");
    assert_ne!(moved[2], first[2], "the landing behind the entry group");
    assert_eq!(moved[3], first[3], "a node that has no part in it");
}

#[test]
fn reload_preserves_last_good_policy_and_diagnosis_respects_rejection() {
    let c = Core::start(r#"{"version":1,"rules":"MATCH,REJECT"}"#).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let test =
        json!({"op":"diagnose","host":"127.0.0.1","port":listener.local_addr().unwrap().port()});
    assert_eq!(rpc(&c, test.clone())["steps"][0]["outcome"], "blocked");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let port = c.listen(0, "fixture").unwrap();
    let path = std::env::temp_dir().join(format!("ar-reload-{}-{port}.json", std::process::id()));
    let mut f = std::fs::File::create_new(&path).unwrap();
    f.write_all(b"invalid").unwrap();
    drop(f);
    c.set_reload_path(path.clone()).unwrap();
    let reload = || {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(
            b"POST /reload HTTP/1.1\r\nAuthorization: Bearer fixture\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        raw[9..12].to_owned()
    };
    assert_eq!(reload(), "400");
    assert_eq!(rpc(&c, test.clone())["outcome"], "reject");
    std::fs::write(&path, r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
    assert_eq!(reload(), "204");
    std::fs::remove_file(path).unwrap();
    assert_eq!(rpc(&c, test)["steps"][1]["outcome"], "ok");
    // The client can finish connect() before the peer becomes readable
    // on Darwin. Poll the nonblocking listener with a hard deadline.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        match listener.accept() {
            Ok(_) => break,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("diagnostic did not reach the listener: {e}"),
        }
    }
}

#[test]
fn preview_uses_only_valid_system_addresses() {
    let core = Core::start(r#"{"version":1,"rules":"IP-CIDR,192.0.2.0/24,DIRECT\nMATCH,REJECT"}"#)
        .unwrap();
    let request = |ip: &str| {
        core.control(&json!({"op":"preview","host":"alias.test","ip":ip,"port":443,"network":"tcp","resolve":false}).to_string())
    };
    for (ip, outcome) in [("192.0.2.7", "direct"), ("203.0.113.1", "reject")] {
        let result: Value = serde_json::from_str(&request(ip).unwrap()).unwrap();
        assert_eq!(result["outcome"], outcome);
    }
    for invalid in ["bad", "0.0.0.0", "198.18.0.4"] {
        assert!(request(invalid).is_err());
    }
}
