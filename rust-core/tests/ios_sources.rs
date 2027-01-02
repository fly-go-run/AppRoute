#![cfg(feature = "proxy")]
use rabbo_rust::Core;
use serde_json::{json, Value};

// iOS saves manual links separately from subscription bodies. Neither source
// is rewritten when one candidate in a mixed list cannot be loaded.
#[test]
fn ios_mixed_links_and_sources() {
    let mut cfg = json!({
        "version": 1, "appProfile": {"version": 1, "subscriptions": [{"id":"sub-a","name":"A"}]},
        "rules": "MATCH,节点选择",
        "shareLinks": "invalid://not-supported\nss://YWVzLTEyOC1nY206dGVzdA@127.0.0.1:1234#Example",
        "sourceBodies": {"sub-a": "proxies:\n  - {name: good, type: socks5, server: 127.0.0.1, port: 9000}\n  - {name: bad, type: trojan, server: example.invalid, port: 443, password: x, skip-cert-verify: true}"},
        "dns": {"tunServers": ["198.18.0.2","fd00:198:18::2"],"fakeIpRange":"198.18.0.1/16","filterAAAA":true}
    });
    assert!(Core::validate(&cfg.to_string()).is_err());
    cfg["allowPartialSources"] = json!(true);
    let core = Core::start(&cfg.to_string()).unwrap();
    let status = || serde_json::from_str::<Value>(&core.status().unwrap()).unwrap();
    assert_eq!(status()["skippedNodes"], 2);
    cfg["sourceBodies"]["sub-a"] = json!("invalid://no-compatible-nodes");
    assert!(core.apply(&cfg.to_string()).is_err());
    assert_eq!(status()["skippedNodes"], 2);
}

#[test]
fn saved_manual_exceptions_do_not_apply_to_changed_or_remote_links() {
    let links = [
        "hysteria2://fixture@127.0.0.1:443?insecure=1&mport=443,442-444/448-445#h",
        "hy2://fixture@127.0.0.1:443?insecure=1&mport=443-448&obfs=salamander&obfs-password=fixture#o",
        "anytls://fixture@127.0.0.1:443?insecure=1&sni=proxy.test#a",
    ];
    let mut cfg = json!({"version":1, "appProfile":{"version":1}, "rules":"MATCH,REJECT",
                          "allowPartialSources":true,"shareLinks":links.join("\n")});
    assert!(Core::validate(&cfg.to_string()).is_err());
    cfg["savedManualLinks"] = json!(links);
    let core = Core::start(&cfg.to_string()).unwrap();
    let s: Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(s["skippedNodes"], 0);
    for link in links {
        cfg["shareLinks"] = json!(link);
        Core::validate(&cfg.to_string()).unwrap();
        cfg["shareLinks"] = json!(link.replace("127.0.0.1", "localhost"));
        assert!(Core::validate(&cfg.to_string()).is_err());
    }
    cfg["shareLinks"] = json!(links[0]);
    cfg["appProfile"]["subscriptions"] = json!([{"id":"s","name":"Test"}]);
    cfg["sourceBodies"] = json!({"s":links[2]});
    assert!(Core::validate(&cfg.to_string()).is_err());
}

// Skipping the only manual link does not take the other sources down with it.
// The link stays refused, and with no node left at all nothing starts.
#[test]
fn a_skipped_manual_link_leaves_the_sources_running() {
    let link = "anytls://fixture@127.0.0.1:443?insecure=1#a";
    let mut cfg = json!({"version":1, "rules":"MATCH,REJECT", "allowPartialSources":true, "shareLinks":link,
        "appProfile":{"version":1,"subscriptions":[{"id":"s","name":"Test"}]},
        "sourceBodies":{"s":"ss://YWVzLTEyOC1nY206dGVzdA@127.0.0.1:1234#Example"}});
    let core = Core::start(&cfg.to_string()).unwrap();
    let s: Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(s["skippedNodes"], 1);
    cfg["sourceBodies"] = json!({});
    cfg["appProfile"]["subscriptions"] = json!([]);
    assert_eq!(
        Core::validate(&cfg.to_string()).unwrap_err(),
        "no usable node"
    );
}

#[test]
fn reality_hints_are_not_tls_exceptions() {
    use base64::Engine;
    let fixture = "vless://1327f091-c2bb-4e7e-9b41-321f9b5f1118@127.0.0.1:443?security=reality&flow=xtls-rprx-vision&sni=proxy.test&fp=chrome&pbk=CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA#v";
    for preset in ["chrome", "qq", "360", "safari", "ios"] {
        let link = fixture.replace("fp=chrome", &format!("fp={preset}&spx=%2F"));
        assert!(rabbo_rust::Probe::from_link(&link).is_some());
        let body = base64::engine::general_purpose::STANDARD.encode(&link);
        let cfg = json!({"version":1,"appProfile":{"version":1,"subscriptions":[{"id":"s","name":"Test"}]},"sourceBodies":{"s":body},"allowPartialSources":true,"rules":"MATCH,REJECT"});
        Core::validate(&cfg.to_string()).unwrap();
    }
    for invalid in [
        "fp=unknown",
        "fp=chrome&allowInsecure=1",
        "fp=chrome&spx=%0A",
    ] {
        assert!(rabbo_rust::Probe::from_link(&fixture.replace("fp=chrome", invalid)).is_none());
    }
}

// Android renders status.groups, iOS reads /proxies. Both must get the
// same concrete nodes, excluding the AUTO and DIRECT controls.
#[test]
fn six_manual_nodes_reach_both_mobile_lists() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let mut links: Vec<_> = (1..=4)
        .map(|i| format!("ss://YWVzLTEyOC1nY206dGVzdA@127.0.0.1:19{i}#n{i}"))
        .collect();
    links.push("trojan://test@127.0.0.1:195?fp=chrome&sni=test.invalid#n5".into());
    links.push("vless://1327f091-c2bb-4e7e-9b41-321f9b5f1118@127.0.0.1:196?security=tls&fp=chrome&headerType=none&sni=test.invalid#n6".into());
    let cfg = json!({"version":1,"appProfile":{"version":1},"rules":"MATCH,节点选择","allowPartialSources":true,"shareLinks":links.join("\n")});
    let core = Core::start(&cfg.to_string()).unwrap();
    let status: Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(status["skippedNodes"], 0);
    let members = status["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "节点选择")
        .unwrap()["members"]
        .as_array()
        .unwrap();
    let android: Vec<_> = members.iter().map(|m| m["name"].clone()).collect();
    let mut s = TcpStream::connect(("127.0.0.1", core.listen(0, "fixture").unwrap())).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    s.write_all(
        b"GET /proxies HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer fixture\r\n\r\n",
    )
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let result: Value = serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(result["proxies"]["节点选择"]["all"], json!(android));
    assert_eq!(
        android
            .iter()
            .filter(|v| *v != "DIRECT" && *v != "自动选择")
            .count(),
        6
    );
}
