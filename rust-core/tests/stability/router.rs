// The parent plays both endpoints, so only the gateway child has a low fd limit.
// Keep application sockets open past upstream failure. No network privileges needed.
use crate::Core;
use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

fn count() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count() - 1
}

fn sample(start: Instant, round: u64, phase: &str, rejected: u64, tcp: u64, first_ms: u128) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let rss = status
        .lines()
        .find(|s| s.starts_with("VmRSS:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap();
    let fd = count();
    let ms = start.elapsed().as_millis();
    println!("LAB phase={phase} ms={ms} round={round} fd={fd} rss={rss} rejected={rejected} tcp={tcp} first_ms={first_ms}");
}

fn ready(core: &Core, base: usize) {
    for _ in 0..200 {
        if core.control(r#"{"op":"connections"}"#).unwrap() == "[]" && count() == base {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("gateway did not drain, base {base}, now {}", count());
}

fn read<const N: usize>(s: &mut TcpStream) -> [u8; N] {
    let mut buf = [0; N];
    s.read_exact(&mut buf).unwrap();
    buf
}

fn gateway(port: u16, seconds: u64, idle: u64) {
    // SAFETY: getrlimit fills a local struct. Only reduce this test child's soft limit.
    unsafe {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim), 0);
        lim.rlim_cur = 256;
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &lim), 0);
    }
    let mut signal = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let node = u16::from_be_bytes(read(&mut signal));
    let config=serde_json::json!({"version":1,"nodes":[{"type":"http","name":"stall","server":"127.0.0.1","port":node}],"rules":"DST-PORT,8888,stall\nMATCH,DIRECT"}).to_string();
    let core = Core::start(&config).unwrap();
    let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = inbound.local_addr().unwrap().port();
    super::redirect::start(&core, inbound, true).unwrap();
    signal.write_all(&target.to_be_bytes()).unwrap();
    let start = Instant::now();
    let base = count();
    let rapid = std::env::var("AR_LAB_RAPID").as_deref() == Ok("1");
    let mut rejected = 0;
    let mut r = 0;
    sample(start, 0, "start", 0, 0, 0);
    while r < 51 || start.elapsed().as_secs() < seconds {
        r += 1;
        core.control(r#"{"op":"network","online":false,"change":1}"#)
            .unwrap();
        let burst: u16 = if r == 1 { 2600 } else { 52 };
        signal.write_all(&burst.to_be_bytes()).unwrap();
        rejected += u64::from(burst);
        let mut msg = read::<1>(&mut signal);
        if msg == *b"S" {
            sample(start, r, "stall", rejected, (r - 1) * 20, 0);
            msg = read(&mut signal);
        }
        assert_eq!(msg, *b"K");
        ready(&core, base);
        if r == 1 {
            for i in 0..idle {
                if i % 10 == 0 {
                    sample(start, r, "idle", rejected, 0, 0);
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        if r % 13 == 0 {
            core.apply(&config).unwrap();
        }
        let change = [3, 0, 2][(r as usize - 1) % 3];
        let begin = Instant::now();
        core.control(&format!(
            r#"{{"op":"network","online":true,"change":{change}}}"#
        ))
        .unwrap();
        signal.write_all(b"O").unwrap();
        assert_eq!(read::<1>(&mut signal), *b"A");
        let first = begin.elapsed().as_millis();
        assert_eq!(read::<1>(&mut signal), *b"K");
        ready(&core, base);
        sample(start, r, "recovered", rejected, r * 20, first);
        if !rapid && r >= 51 && start.elapsed().as_secs() < seconds {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    signal.write_all(&0u16.to_be_bytes()).unwrap();
    sample(start, r, "end", rejected, r * 20, 0);
}

fn request(target: u16, ip: [u8; 4], port: u16) -> TcpStream {
    let mut client = TcpStream::connect(("127.0.0.1", target)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    client.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read::<2>(&mut client), [5, 0]);
    let [a, b, c, d] = ip;
    let [hi, lo] = port.to_be_bytes();
    client.write_all(&[5, 1, 0, 1, a, b, c, d, hi, lo]).unwrap();
    client
}

#[test]
#[ignore = "isolated Linux gateway soak, run via scripts/stability.py"]
fn recovery() {
    if let Ok(port) = std::env::var("AR_LAB_PORT") {
        let value = |name| {
            std::env::var(name)
                .unwrap_or_else(|_| "0".into())
                .parse()
                .unwrap()
        };
        return gateway(
            port.parse().unwrap(),
            value("AR_LAB_SECONDS"),
            value("AR_LAB_IDLE"),
        );
    }
    let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
    let port = |s: &TcpListener| s.local_addr().unwrap().port();
    let signal = bind();
    let stall = bind();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .env("AR_LAB_PORT", port(&signal).to_string())
        .args([
            "--exact",
            "router::stability::recovery",
            "--ignored",
            "--nocapture",
        ])
        .spawn()
        .unwrap();
    let (mut sync, _) = signal.accept().unwrap();
    sync.write_all(&port(&stall).to_be_bytes()).unwrap();
    let target = u16::from_be_bytes(read(&mut sync));
    let echo = bind();
    let dead = port(&bind());
    let mut keep = VecDeque::new();
    let mut first = true;
    loop {
        let n = u16::from_be_bytes(read(&mut sync));
        if n == 0 {
            break;
        }
        for _ in 0..n {
            let mut client = request(target, [127, 0, 0, 1], dead);
            assert_eq!(read::<10>(&mut client)[1], 5);
            keep.push_back(client);
            // Bound the client fixture as well as the process under test.
            if keep.len() > 512 {
                keep.pop_front();
            }
        }
        if first {
            first = false;
            let mut slow = Vec::new();
            for _ in 0..48 {
                let client = request(target, [203, 0, 113, 9], 8888);
                let (mut peer, _) = stall.accept().unwrap();
                assert_eq!(read::<7>(&mut peer), *b"CONNECT");
                slow.push((client, peer));
            }
            sync.write_all(b"S").unwrap();
            for (mut client, _peer) in slow {
                assert_eq!(read::<10>(&mut client)[1], 5);
                keep.push_back(client);
            }
        }
        sync.write_all(b"K").unwrap();
        assert_eq!(read::<1>(&mut sync), *b"O");
        for i in 0..20 {
            let mut client = request(target, [127, 0, 0, 1], port(&echo));
            assert_eq!(read::<10>(&mut client)[1], 0);
            let (mut peer, _) = echo.accept().unwrap();
            client.write_all(b"up").unwrap();
            assert_eq!(read::<2>(&mut peer), *b"up");
            client.shutdown(std::net::Shutdown::Write).unwrap();
            peer.write_all(b"ok").unwrap();
            assert_eq!(read::<2>(&mut client), *b"ok");
            if i == 0 {
                sync.write_all(b"A").unwrap();
            }
        }
        sync.write_all(b"K").unwrap();
    }
    assert!(child.wait().unwrap().success());
}
