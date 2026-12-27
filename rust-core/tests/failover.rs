#![cfg(feature = "proxy")]

use approute_rust::Core;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(4);

async fn listener() -> (TcpListener, u16) {
    let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

fn config(port: u16, first: u16, next: u16) -> Value {
    json!({
        "version": 1, "mixedPort":port,
        "nodes":[
            {"name":"primary","type":"http","server":"127.0.0.1","port":first},
            {"name":"backup","type":"socks5","server":"127.0.0.1","port":next}
        ],
        "groups":[
            {"name":"auto","type":"url-test","members":["primary","backup"],"url":"http://check.test/path"},
            {"name":"pick","type":"select","members":["auto","primary","REJECT","DIRECT"],"initial":"auto"}
        ],
        "strict": true, "rules":"MATCH,pick"
    })
}

fn control(core: &Core, args: Value) -> Value {
    serde_json::from_str(&core.control(&args.to_string()).unwrap()).unwrap()
}

// Suspend scheduled probes so the first dial really uses the failing member.
fn paused(cfg: &Value) -> Core {
    let core = Core::start(
        &json!({"version":1, "mixedPort":cfg["mixedPort"],"rules":"MATCH,REJECT"}).to_string(),
    )
    .unwrap();
    control(&core, json!({"op":"network","online":false,"change":1}));
    core.apply(&cfg.to_string()).unwrap();
    core
}

async fn request(port: u16) -> TcpStream {
    let mut app = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    app.write_all(b"CONNECT end.test:443 HTTP/1.1\r\n\r\nping")
        .await
        .unwrap();
    app
}

async fn read_headers(s: &mut TcpStream) -> Vec<u8> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(s.read_u8().await.unwrap());
        assert!(header.len() < 2048);
    }
    header
}

async fn reply_socks(next: &TcpListener) -> TcpStream {
    let (mut node, _) = next.accept().await.unwrap();
    let mut greeting = [0; 3];
    node.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    node.write_all(&[5, 0]).await.unwrap();
    let mut header = [0; 15];
    node.read_exact(&mut header).await.unwrap();
    assert_eq!(&header, b"\x05\x01\x00\x03\x08end.test\x01\xbb");
    node.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    node
}

#[tokio::test]
async fn automatic_members_race_without_replaying_payload_or_overriding_manual_selection() {
    let (slow, first) = listener().await;
    let (good, backup) = listener().await;
    let port = listener().await.1;
    let cfg = config(port, first, backup);
    let core = paused(&cfg);
    timeout(LIMIT, async {
        let mut app = request(port).await;
        let (mut stalled, _) = slow.accept().await.unwrap();
        assert!(read_headers(&mut stalled)
            .await
            .starts_with(b"CONNECT end.test:443 "));
        // The current member gets its head start, then the other is raced.
        assert!(timeout(Duration::from_millis(100), good.accept())
            .await
            .is_err());
        let mut winner = reply_socks(&good).await;
        assert!(read_headers(&mut app).await.starts_with(b"HTTP/1.1 200"));
        let mut body = [0; 4];
        winner.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"ping");
        assert_eq!(stalled.read(&mut body).await.unwrap(), 0);
        assert_eq!(
            control(&core, json!({"op":"connections"}))[0]["chain"],
            json!(["backup"])
        );
        core.select("pick", "primary").unwrap();
        core.apply(&cfg.to_string()).unwrap();
        let mut other = request(port).await;
        let (mut manual, _) = slow.accept().await.unwrap();
        read_headers(&mut manual).await;
        drop(manual);
        assert!(read_headers(&mut other).await.starts_with(b"HTTP/1.1 502"));
        assert!(timeout(Duration::from_millis(100), good.accept())
            .await
            .is_err());
        for member in ["REJECT", "DIRECT"] {
            core.select("pick", member).unwrap();
            assert!(read_headers(&mut request(port).await)
                .await
                .starts_with(b"HTTP/1.1 403"));
        }
        // Explicit selections and rule-only updates preserve the open path.
        winner.write_all(b"kept").await.unwrap();
        app.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"kept");
        let mut removed = cfg.clone();
        removed["nodes"].as_array_mut().unwrap().pop();
        removed["groups"][0]["members"] = json!(["primary"]);
        core.apply(&removed.to_string()).unwrap();
        assert_eq!(app.read(&mut body).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn three_silent_members_do_not_block_a_fourth_healthy_member() {
    let (silent, first) = listener().await;
    let (good, backup) = listener().await;
    let port = listener().await.1;
    let mut cfg = config(port, first, backup);
    for name in ["second", "third"] {
        let mut node = cfg["nodes"][0].clone();
        node["name"] = json!(name);
        cfg["nodes"].as_array_mut().unwrap().push(node);
    }
    cfg["groups"][0]["members"] = json!(["primary", "second", "third", "backup"]);
    let _core = paused(&cfg);
    timeout(Duration::from_secs(9), async {
        let mut app = request(port).await;
        let mut held = Vec::new();
        for _ in 0..3 {
            let (mut socket, _) = silent.accept().await.unwrap();
            read_headers(&mut socket).await;
            held.push(socket);
        }
        let mut buf = [0; 4];
        assert_eq!(held[0].read(&mut buf).await.unwrap(), 0);
        let mut winner = reply_socks(&good).await;
        assert!(read_headers(&mut app).await.starts_with(b"HTTP/1.1 200"));
        winner.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn refusal_does_not_wait_for_the_timer_and_udp_uses_capable_node() {
    let (good, backup) = listener().await;
    let port = listener().await.1;
    let mut cfg = config(port, listener().await.1, backup);
    cfg["groups"][0]["type"] = json!("fallback");
    let core = paused(&cfg);
    for (network, expected) in [("tcp", "primary"), ("udp", "backup")] {
        let p = control(
            &core,
            json!({"op":"preview","host":"end.test","port":1234,"network":network}),
        );
        assert_eq!(p["candidateChain"], json!([expected]));
    }
    timeout(Duration::from_secs(1), async {
        let mut app = request(port).await;
        let _node = reply_socks(&good).await;
        assert!(read_headers(&mut app).await.starts_with(b"HTTP/1.1 200"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_application_dial_requests_a_fresh_health_check_before_the_next_tick() {
    let (primary, first) = listener().await;
    let port = listener().await.1;
    let mut cfg = config(port, first, listener().await.1);
    cfg["groups"][0]["members"] = json!(["primary"]);
    let core = Core::start(&cfg.to_string()).unwrap();
    timeout(LIMIT, async {
        let (mut probe, _) = primary.accept().await.unwrap();
        assert!(read_headers(&mut probe)
            .await
            .starts_with(b"CONNECT check.test:80 "));
        probe.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        assert!(read_headers(&mut probe).await.starts_with(b"GET /path "));
        probe
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        while !control(&core, json!({"op":"status"}))["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "auto" && g["members"][0]["delayMs"].is_number())
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut app = request(port).await;
        let (mut node, _) = primary.accept().await.unwrap();
        assert!(read_headers(&mut node)
            .await
            .starts_with(b"CONNECT end.test:443 "));
        drop(node);
        assert!(read_headers(&mut app).await.starts_with(b"HTTP/1.1 502"));
        let (mut retry, _) = primary.accept().await.unwrap();
        assert!(read_headers(&mut retry)
            .await
            .starts_with(b"CONNECT check.test:80 "));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn overlapping_groups_share_checks_and_rule_updates_keep_measurements() {
    let (good, port) = listener().await;
    let mut cfg = config(0, port, listener().await.1);
    cfg["groups"][0]["members"] = json!(["primary"]);
    let mut second = cfg["groups"][0].clone();
    second["name"] = json!("other");
    cfg["groups"].as_array_mut().unwrap().push(second);
    let core = Core::start(&cfg.to_string()).unwrap();
    timeout(LIMIT, async {
        let (mut node, _) = good.accept().await.unwrap();
        assert!(read_headers(&mut node)
            .await
            .starts_with(b"CONNECT check.test:80 "));
        node.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        assert!(read_headers(&mut node).await.starts_with(b"GET /path "));
        node.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        let measured = || {
            let state = control(&core, json!({"op":"status"}));
            state["groups"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|group| group["members"][0]["delayMs"].is_number())
                .count()
        };
        while measured() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cfg["rules"] = json!("DOMAIN,deny.test,REJECT\nMATCH,pick");
        core.apply(&cfg.to_string()).unwrap();
        assert_eq!(measured(), 2);
        assert!(timeout(Duration::from_millis(150), good.accept())
            .await
            .is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mobile_same_path_wakes_skip_recent_checks_but_a_path_change_reprobes() {
    use approute_rust::platform::{Platform, Target};
    for target in [Target::Ios, Target::Android] {
        let (primary, first) = listener().await;
        let port = listener().await.1;
        let mut cfg = config(port, first, listener().await.1);
        cfg["groups"][0]["members"] = json!(["primary"]);
        let core = Core::start_for(&cfg.to_string(), Platform::for_target(target)).unwrap();
        timeout(LIMIT, async {
            let (mut probe, _) = primary.accept().await.unwrap();
            assert!(read_headers(&mut probe)
                .await
                .starts_with(b"CONNECT check.test:80 "));
            probe.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            assert!(read_headers(&mut probe).await.starts_with(b"GET /path "));
            probe
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            while !control(&core, json!({"op":"status"}))["groups"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["name"] == "auto" && g["members"][0]["delayMs"].is_number())
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Make this an active group. An unused group would skip both kinds of wakes.
            let mut app = request(port).await;
            let (mut node, _) = primary.accept().await.unwrap();
            assert!(read_headers(&mut node)
                .await
                .starts_with(b"CONNECT end.test:443 "));
            node.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            assert!(read_headers(&mut app).await.starts_with(b"HTTP/1.1 200"));
            for _ in 0..6 {
                control(&core, json!({"op":"network","online":false,"change":1}));
                control(&core, json!({"op":"network","online":true,"change":0}));
                assert!(timeout(Duration::from_millis(35), primary.accept())
                    .await
                    .is_err());
            }
            control(&core, json!({"op":"network","online":true,"change":2}));
            let (mut fresh, _) = primary.accept().await.unwrap();
            assert!(read_headers(&mut fresh)
                .await
                .starts_with(b"CONNECT check.test:80 "));
        })
        .await
        .unwrap();
    }
}
