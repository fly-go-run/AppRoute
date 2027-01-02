#[cfg(feature = "proxy")]
mod desktop;
#[cfg(feature = "proxy")]
mod engine;
#[cfg(feature = "modules")]
mod http_modules;
mod keywords;
#[cfg(feature = "proxy")]
mod policy;
#[cfg(all(feature = "router", target_os = "linux"))]
pub mod router;
#[cfg(feature = "proxy")]
mod wire;
#[cfg(feature = "proxy")]
pub use engine::Core;
#[cfg(feature = "proxy")]
mod dns;
#[cfg(feature = "proxy")]
mod fakeip;
#[cfg(all(feature = "proxy", unix))]
mod ffi;
#[cfg(feature = "proxy")]
mod relay;
#[cfg(feature = "proxy")]
mod sniff;
#[cfg(feature = "proxy")]
mod ss;
#[cfg(feature = "proxy")]
mod tun;
#[cfg(feature = "proxy")]
mod udp;
#[cfg(feature = "proxy")]
mod worker;
#[cfg(feature = "proxy")]
pub use tun::Tunnel;
#[cfg(feature = "proxy")]
mod group;
#[cfg(feature = "proxy")]
mod import;
#[cfg(feature = "proxy")]
mod metrics;
#[cfg(feature = "proxy")]
mod rules;
#[cfg(feature = "proxy")]
mod secure;
#[cfg(all(feature = "proxy", unix))]
pub use tun::Attached;
#[cfg(feature = "proxy")]
mod subscription;
#[cfg(feature = "proxy")]
pub use group::Probe;
#[cfg(feature = "proxy")]
mod anytls;
#[cfg(feature = "proxy")]
mod grpc;
#[cfg(feature = "proxy")]
mod quic;
#[cfg(feature = "proxy")]
mod reality;
#[cfg(feature = "proxy")]
mod transport;
#[cfg(feature = "proxy")]
mod vision;
#[cfg(feature = "proxy")]
mod vmess;
#[cfg(feature = "proxy")]
mod websocket;
#[cfg(feature = "proxy")]
mod xudp;

#[cfg(feature = "proxy")]
mod builtin;
#[cfg(feature = "proxy")]
mod candidate;
#[cfg(feature = "proxy")]
mod defaults;
// Public for tests/conformance.rs, which checks every target's defaults.
#[cfg(feature = "proxy")]
mod chain;
#[cfg(feature = "proxy")]
mod control;
#[cfg(feature = "proxy")]
mod document;
#[cfg(feature = "proxy")]
mod gateway;
#[cfg(feature = "proxy")]
mod management;
#[cfg(feature = "proxy")]
#[doc(hidden)]
pub mod platform;
#[cfg(feature = "proxy")]
mod rest;
#[cfg(feature = "proxy")]
mod selections;
#[cfg(feature = "proxy")]
#[doc(hidden)]
pub mod sources;
#[cfg(feature = "proxy")]
mod ss22;
#[cfg(feature = "proxy")]
pub(crate) mod store;
#[cfg(all(feature = "proxy", unix))]
mod tailnet;
#[cfg(feature = "proxy")]
#[doc(hidden)]
pub mod traffic;

// A panic may not unwind through the C ABI. Preserve each entry point's
// existing failure value. The caller still owns pointer validity and lifetime.
fn ffi_result<T>(failure: T, run: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        #[cfg(feature = "proxy")]
        init_tls();
        run()
    }))
    .unwrap_or(failure)
}

// Select a provider before either half of the combined static library can
// construct a rustls config. The SDK also enables aws-lc.
#[cfg(feature = "proxy")]
pub fn init_tls() {
    static TLS: std::sync::Once = std::sync::Once::new();
    TLS.call_once(|| {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    });
}

// Exercise the production dial and timeout futures on the caller's stack.
// Running only the client here with Core's normal workers would miss overflows.
#[cfg(all(test, feature = "proxy", not(debug_assertions)))]
#[test]
fn dial_on_small_stack() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::Duration,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let core = Core::start(
        &serde_json::json!({"version":1,"rules":"MATCH,p",
       "nodes":[{"name":"p","type":"http","server":"127.0.0.1","port":port}]})
        .to_string(),
    )
    .unwrap();
    let plan = core
        .state
        .plan(policy::Flow {
            host: "end.test",
            port: 443,
            process: "",
            path: "",
            user: "",
            strict: true,
            udp: false,
            source: None,
            in_port: None,
            kind: "tcp",
            in_name: "tun",
        })
        .unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            s.read_exact(&mut b).unwrap();
            buf.push(b[0]);
            assert!(buf.len() < 4096);
        }
        assert!(buf.starts_with(b"CONNECT end.test:443 "));
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
    });
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let _link = tokio::time::timeout(Duration::from_secs(4), wire::dial(plan, 443))
                        .await
                        .unwrap()
                        .unwrap();
                });
        })
        .unwrap()
        .join()
        .unwrap();
    server.join().unwrap();
}
