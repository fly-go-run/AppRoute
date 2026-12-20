#![cfg(feature = "proxy")]
use approute_rust::Core;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;

#[test]
fn example_validation_uses_no_listeners() {
    for config in [
        include_str!("../examples/shadowsocks.json"),
        include_str!("../examples/local.json"),
        include_str!("../examples/upstream.json"),
        include_str!("../examples/enhanced.json"),
        include_str!("../examples/clash.yaml"),
        include_str!("../examples/transports.yaml"),
    ] {
        Core::validate(config).unwrap();
    }
}

#[test]
fn import_sources_and_choose_by_id() {
    let text="ss://YWVzLTEyOC1nY206dGVzdA@127.0.0.1:1234#Test%20Node\ntrojan://abc@127.0.0.1:443?sni=proxy.test#TLS";
    let sources = json!({"alpha":STANDARD.encode(text),"beta":"proxies:\n  - {name: Test Node, type: socks5, server: 127.0.0.1, port: 5000}"});
    let cfg = json!({"version":1,"shareLinks":"vless://1327f091-c2bb-4e7e-9b41-321f9b5f1118@127.0.0.1:8443?security=tls&sni=proxy.test#local",
        "sourceBodies":sources,"groups":[{"name":"pick","type":"select","initial":"Test Node · alpha","sources":["alpha"],"filter":"^Test"}],"rules":"MATCH,pick"});
    let core = Core::start(&cfg.to_string()).unwrap();
    assert!(core.select("pick", "Test Node · beta").is_err());
    assert!(core.select("pick", "TLS · alpha").is_err());
    core.select("pick", "Test Node · alpha").unwrap();
    assert!(!core.status().unwrap().contains("proxy.test"));
    let mut bad = cfg.clone();
    bad["sourceBodies"]["alpha"] = json!("trojan://secret@127.0.0.1:443?allowInsecure=1#secret");
    let err = core.apply(&bad.to_string()).unwrap_err();
    assert!(!err.contains("secret"));
    core.select("pick", "Test Node · alpha").unwrap();
}

#[test]
fn unsupported_imports_and_certificate_bypass_are_rejected() {
    for link in [
        "trojan://auth@127.0.0.1:443?type=ws&path=%2F%3Fed%3D-1",
        "trojan://auth@127.0.0.1:443?allowInsecure=true",
        "vless://1327f091-c2bb-4e7e-9b41-321f9b5f1118@127.0.0.1:443?security=reality",
        "ss://YWVzLTEyOC1nY206dGVzdA@127.0.0.1:1234?plugin=test",
    ] {
        assert!(Core::validate(
            &json!({"version":1,"shareLinks":link,"rules":"MATCH,DIRECT"}).to_string()
        )
        .is_err());
    }
    assert!(Core::validate("allow-lan: true\nrules: [\"MATCH,DIRECT\"]").is_err());
    assert!(Core::validate("proxies: [{name: a, type: trojan, server: test, port: 1, password: z, skip-cert-verify: true}]\nrules: [\"MATCH,a\"]").is_err());
}

#[test]
fn app_default_profile_uses_bundled_snapshots_without_fetching() {
    let mut cfg = json!({
        "version":1,
        "appProfile":include_str!("../../core/engine/testdata/default_profile.json"),
        "rules":include_str!("../../core/engine/testdata/default_rules.txt"),
        "shareLinks":"ss://YWVzLTEyOC1nY206dGVzdA@127.0.0.1:1234#Example"
    });
    Core::validate(&cfg.to_string()).unwrap();
    cfg["appProfile"] = json!({"version":1,"ruleSets":[{"name":"x","url":"https://invalid.test/list.txt","format":"text","behavior":"domain"}]});
    assert!(Core::validate(&cfg.to_string()).is_err());
}

#[test]
fn websocket_links_and_clash_settings_are_strict() {
    for input in [
        "trojan://p@127.0.0.1:443?type=ws&path=%2Fws&host=origin.test&sni=proxy.test",
        "vless://1327f091-c2bb-4e7e-9b41-321f9b5f1118@127.0.0.1:8443?type=ws&security=tls&path=%2Fws",
        "proxies:\n  - {name: test, type: vless, server: 127.0.0.1, port: 8080, uuid: 1327f091-c2bb-4e7e-9b41-321f9b5f1118, network: ws, ws-opts: {path: /ws, headers: {Host: example.test}}}"
    ] {
        Core::validate(&json!({"version":1,"sourceBodies":{"a":input},"rules":"MATCH,REJECT"}).to_string()).unwrap();
    }
    for extra in [
        "type=ws&path=abc",
        "type=ws&host=host%0D%0Aother",
        "type=ws&path=%2F%20x",
        "type=ws&ed=2000&eh=Host",
        "type=ws&path=%2Fws%3Fed%3D2048&ed=128&eh=Sec-WebSocket-Protocol",
        "path=/test",
        "type=grpc",
    ] {
        let links = format!("trojan://not-for-logs@127.0.0.1:443?{extra}");
        let err = Core::validate(
            &json!({"version":1,"shareLinks":links,"rules":"MATCH,REJECT"}).to_string(),
        )
        .unwrap_err();
        assert!(!err.contains("not-for-logs"));
    }
}

#[test]
fn anytls_and_grpc_config_checks() {
    for text in [
        "anytls://password@[::1]/?sni=proxy.test&insecure=0",
        "anytls://password@proxy.test?alpn=h2%2Chttp%2F1.1",
        "anytls://my%21password@127.0.0.1:443?sni=proxy.test#A",
        "vless://1327f091-c2bb-4e7e-9b41-321f9b5f1118@127.0.0.1:443?type=grpc&serviceName=fixture&mode=gun&security=tls",
        "trojan://p@127.0.0.1:443?type=grpc&serviceName=demo",
        "proxies:\n  - {name: a, type: trojan, server: 127.0.0.1, port: 443, password: test, network: grpc, grpc-opts: {grpc-service-name: fixture}}"
    ] {
        Core::validate(&json!({"version":1,"sourceBodies":{"a":text},"rules":"MATCH,REJECT"}).to_string()).unwrap();
    }
    for node in [
        json!({"type":"trojan","password":"x","network":"ws","alpn":["h2"]}),
        json!({"type":"anytls","password":"x","alpn":[""]}),
        json!({"type":"anytls","password":"x","tls":false}),
        json!({"type":"anytls","password":"x","network":"ws"}),
        json!({"type":"anytls","password":""}),
        json!({"type":"trojan","password":"x","network":"grpc","grpcOpts":{"serviceName":"bad/path"}}),
        json!({"type":"trojan","password":"x","network":"ws","grpcOpts":{"serviceName":"test"}}),
        json!({"type":"socks5","network":"grpc","grpcOpts":{"serviceName":"test"}}),
    ] {
        let mut value = node;
        value["name"] = json!("node");
        value["server"] = json!("127.0.0.1");
        value["port"] = json!(12345);
        assert!(Core::validate(
            &json!({"version":1,"nodes":[value],"rules":"MATCH,node"}).to_string()
        )
        .is_err());
    }
}

#[test]
fn quic_reality_and_vmess_subscription_validation() {
    let id = "1327f091-c2bb-4e7e-9b41-321f9b5f1118";
    let key = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let validate = |s: &str| {
        Core::validate(&json!({"version":1,"shareLinks":s,"rules":"MATCH,REJECT"}).to_string())
    };
    let reality=format!("vless://{id}@127.0.0.1:443?security=reality&flow=xtls-rprx-vision&sni=proxy.test&pbk={key}");
    let mut vmess = json!({"v":"2","ps":"fixture","add":"127.0.0.1","port":443,"id":id,"aid":"0","net":"ws","path":"/ws","type":"none","tls":"tls","scy":"auto","allowInsecure":false});
    let link = |v: &serde_json::Value| format!("vmess://{}", STANDARD.encode(v.to_string()));
    for good in [
        "hy2://fixture@[::1]/?sni=proxy.test&insecure=0".to_owned(),
        "hysteria2://fixture@127.0.0.1:8080?sni=proxy.test".to_owned(),
        format!("tuic://{id}:fixture@proxy.test?udp_relay_mode=quic&congestion_control=bbr"),
        format!("{reality}&sid=12ab"),
        format!("vless://{id}@127.0.0.1:443?security=tls&packetEncoding=xudp"),
        format!("vmess://{id}@127.0.0.1:443?encryption=auto&type=ws&path=%2Fws&security=tls&sni=proxy.test#local"),
        link(&vmess),
    ] {
        validate(&good).unwrap();
    }
    vmess["allowInsecure"] = json!(true);
    for bad in [
        link(&vmess),
        format!("vmess://{id}@127.0.0.1:443?encryption=none"),
        format!("vmess://{id}@127.0.0.1:443?security=tls&allowInsecure=1"),
        format!("vmess://{id}@127.0.0.1:443?aid=1"),
        format!("{reality}&sid=+1"),
        format!("{reality}&sid=abc"),
        format!("{reality}&sid=ffffffffffffffffff"),
        format!("{reality}&type=ws"),
        reality.replace(key, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        format!("tuic://{id}:private-test@proxy.test?udp_relay_mode=bad"),
        "hy2://private-test@proxy.test?insecure=1".to_owned(),
        "hysteria2://private-test@proxy.test?obfs=unknown".to_owned(),
    ] {
        let error = validate(&bad).unwrap_err();
        assert!(!error.contains("private-test") && !error.contains(id));
    }
    for mut value in [
        json!({"type":"vmess","uuid":id,"alterId":1}),
        json!({"type":"vmess","uuid":id,"cipher":"none"}),
        json!({"type":"vless","uuid":id,"flow":"xtls-rprx-vision","tls":false}),
        json!({"type":"vless","uuid":id,"flow":"xtls-rprx-vision","packetEncoding":"none"}),
        json!({"type":"tuic","uuid":id,"password":"fixture","tls":false}),
        json!({"type":"hy2","password":"fixture","alpn":["h2"]}),
        json!({"type":"hy2","password":"fixture","network":"ws"}),
        json!({"type":"hy2","password":"fixture","udpRelayMode":"quic"}),
        json!({"type":"socks5","packetEncoding":"xudp"}),
    ] {
        value["name"] = json!("proxy");
        value["server"] = json!("127.0.0.1");
        value["port"] = json!(443);
        assert!(Core::validate(
            &json!({"version":1,"nodes":[value],"rules":"MATCH,proxy"}).to_string()
        )
        .is_err());
    }
}

#[test]
fn extra_protocol_and_rule_sources() {
    let source="hy2://secret@127.0.0.1:443,8443-8445?sni=proxy.test&obfs=salamander&obfs-password=mask&hop-interval=15";
    let mut cfg = json!({"version":1,"shareLinks":source,"rules":"MATCH,REJECT"});
    Core::validate(&cfg.to_string()).unwrap();
    for bad in [
        source.replace("443,8443-8445", "443,440-500"),
        source.replace("salamander", "invalid"),
        source.replace("interval=15", "interval=0"),
    ] {
        cfg["shareLinks"] = json!(bad);
        assert!(Core::validate(&cfg.to_string()).is_err());
    }
    let doc = json!({"version":1,"appProfile":{"version":1,"ruleSets":[{"name":"local","behavior":"domain","format":"text","url":"secret:k"}]},
        "ruleSources":{"local":["https://test.invalid/secret","text"]},
        "ruleBodies":{"local":json!({"behavior":"domain","payload":["+.example.test"]}).to_string()},
        "rules":"RULE-SET,local,DIRECT\nMATCH,REJECT"});
    let c = Core::start(&doc.to_string()).unwrap();
    assert!(!c.status().unwrap().contains("secret"));
    let route = c
        .control(r#"{"op":"preview","host":"one.example.test","port":443,"network":"tcp"}"#)
        .unwrap();
    assert!(route.contains("direct"));
}

#[test]
fn mixed_mobile_source_keeps_valid_nodes_without_weakening_tls() {
    let bad = "  - {name: insecure, type: trojan, server: test.invalid, port: 443, password: x, skip-cert-verify: true}";
    let good = "  - {name: valid, type: socks5, server: 127.0.0.1, port: 9000}";
    let pinned = "  - {name: pinned, type: trojan, server: test.invalid, port: 443, password: x, fingerprint: unsupported}";
    let mut cfg = json!({"version":1, "rules":"MATCH,节点选择",
        "appProfile":{"version":1,"localSources":[{"id":"android","name":"Android"}]},
        "sourceBodies":{"android":format!("proxies:\n{bad}\n{good}\n{pinned}\n{good}")}});
    assert!(Core::validate(&cfg.to_string()).is_err());
    cfg["allowPartialSources"] = json!(true);
    Core::validate(&cfg.to_string()).unwrap();
    cfg["sourceBodies"]["android"] = json!(format!("proxies:\n{bad}\n{pinned}"));
    assert!(Core::validate(&cfg.to_string()).is_err());
}

#[test]
fn local_android_hysteria_exception_is_not_inherited_by_other_sources() {
    let input = "proxies:\n  - {name: h, type: hysteria2, password: example, server: localhost, port: 10000, skip-cert-verify: true}";
    let mut cfg = json!({"version":1, "rules":"MATCH,节点选择",
        "appProfile":{"version":1,"localSources":[{"id":"local","name":"test"}]},
        "sourceBodies":{"local":input}});
    assert!(Core::validate(&cfg.to_string()).is_err());
    cfg["allowPartialSources"] = json!(true);
    Core::validate(&cfg.to_string()).unwrap();
    cfg["appProfile"] = json!({"version":1,"subscriptions":[{"id":"local","name":"test"}]});
    assert!(Core::validate(&cfg.to_string()).is_err());
}

#[test]
fn anytls_pin_must_be_a_full_sha256() {
    let mut cfg = json!({"version":1,"rules":"MATCH,a","nodes":[{"name":"a","type":"anytls","server":"localhost","port":1234,"password":"example","fingerprint":"00:12"}]});
    assert!(Core::validate(&cfg.to_string()).is_err());
    cfg["nodes"][0]["fingerprint"] = json!((["ab"; 32].join(":")));
    Core::validate(&cfg.to_string()).unwrap();
    cfg["nodes"][0]["type"] = json!("trojan");
    Core::validate(&cfg.to_string()).unwrap();
    cfg["nodes"][0]["tls"] = json!(false);
    assert!(Core::validate(&cfg.to_string()).is_err());
}

#[test]
fn hysteria_pin_is_required_even_with_insecure_hint() {
    let pin = ["ab"; 32].join(":");
    let validate = |s: &str| {
        let cfg = json!({"version":1,"shareLinks":s,"rules":"MATCH,REJECT"});
        Core::validate(&cfg.to_string()).is_ok()
    };
    let base = "hy2://fixture@proxy.test:443?insecure=1";
    for key in ["pinSHA256", "hpkp"] {
        assert!(validate(&format!("{base}&{key}={pin}")));
        assert!(!validate(&format!("{base}&{key}=bad")));
    }
    assert!(!validate(base));
    assert!(!validate(&format!("{base}&hpkp={pin}&pinSHA256={pin}")));
    let yaml = format!("proxies:\n  - {{name: h, type: hysteria2, password: example, server: localhost, port: 10000, skip-cert-verify: true, fingerprint: '{pin}'}}");
    assert!(validate(&yaml));
    assert!(!validate(&yaml.replace(&pin, "bad")));
}

#[test]
fn repeated_hysteria_hop_list_requires_agreement_and_tls() {
    let validate = |query: &str| {
        let link = format!("hy2://test@localhost:443,440-500?peer=proxy.test&alpn=h3&{query}");
        let cfg = json!({"version":1,"shareLinks":link,"rules":"MATCH,REJECT"});
        Core::validate(&cfg.to_string()).is_ok()
    };
    let same = "mport=443%2C440-500";
    assert!(validate(same));
    assert!(!validate("mport=443,440-501"));
    assert!(!validate(&format!("{same}&insecure=1")));
    assert!(validate(&format!(
        "{same}&insecure=1&pinSHA256={}",
        "ab".repeat(32)
    )));
}

#[test]
fn imported_preferences_and_ws_early_data_preserve_transport_and_tls() {
    let id = "1327f091-c2bb-4e7e-9b41-321f9b5f1118";
    for url in [
        "trojan://a@127.0.0.1:443?type=tcp&fp=chrome&headerType=none".to_owned(),
        format!("vless://{id}@127.0.0.1:443?security=tls&fp=chrome&headerType=none"),
        format!("vmess://{id}@127.0.0.1:443?security=tls&fp=chrome&encryption=auto"),
        format!("tuic://{id}:password@localhost:443?reduce_rtt=1"),
        "hy2://password@localhost:443?up=12&down=300".to_owned(),
        "trojan://a@127.0.0.1:443?type=ws&path=%2Fws%3Fed%3D2048&host=proxy.test".to_owned(),
        "trojan://a@127.0.0.1:443?type=ws&ed=2048&host=proxy.test".to_owned(),
        "socks://user:pw@127.0.0.1:1080".to_owned(),
        "https://user:pw@127.0.0.1:443?tls=true&sni=proxy.test".to_owned(),
        "socks5://user:pw@127.0.0.1:1080?tls=true".to_owned(),
        format!("vless://{id}@127.0.0.1:443?security=tls&type=xhttp&mode=stream-up&path=%2Ftest&host=proxy.test"),
        format!("vless://{}?remarks=Test&security=tls",STANDARD.encode(format!("none:{id}@127.0.0.1:443"))),
    ] {
        assert!(approute_rust::Probe::from_link(&url).is_some(),"{url}");
        let insecure=format!("{url}&allowInsecure=1");
        assert!(approute_rust::Probe::from_link(&insecure).is_none());
    }
}

#[test]
fn unsupported_transport_security_combinations_cannot_fall_back() {
    let id = "1327f091-c2bb-4e7e-9b41-321f9b5f1118";
    let prefix = format!("vless://{id}@127.0.0.1:443?security=tls&type=xhttp");
    for url in [
        "https://user:pw@localhost:443?tls=false".to_owned(),
        format!("http://user:pw@localhost:443?pcs={}", "aa".repeat(32)),
        format!("{prefix}&mode=invalid"),
        format!("{prefix}&host=host.test%3A0"),
        format!("{prefix}&extra=%7B%7D"),
        format!("{prefix}&alpn=http%2F1.1"),
        format!("{prefix}&ed=2048"),
    ] {
        assert!(approute_rust::Probe::from_link(&url).is_none(), "{url}");
    }
}

#[test]
fn singbox_outbounds_preserve_tls_and_skip_only_in_partial_mode() {
    let valid = json!({"tag":"node","type":"http","server":"localhost","server_port":8443,
        "tls":{"enabled":true,"server_name":"fixture.test"}});
    let body = |nodes: serde_json::Value| json!({"outbounds":nodes}).to_string();
    let mut cfg = json!({"version":1,"rules":"MATCH,REJECT","appProfile":{"version":1,
        "subscriptions":[{"id":"src","name":"Source"}]},"sourceBodies":{"src":body(json!([valid]))}});
    Core::validate(&cfg.to_string()).unwrap();
    let mut pinned = valid.clone();
    pinned["tag"] = json!("bad");
    pinned["tls"]["certificate_public_key_sha256"] = json!(["unsupported"]);
    cfg["sourceBodies"]["src"] =
        json!(body(json!([valid,pinned,{"type":"direct","tag":"direct"}])));
    assert!(Core::validate(&cfg.to_string()).is_err());
    cfg["allowPartialSources"] = json!(true);
    let core = Core::start(&cfg.to_string()).unwrap();
    let status: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(status["skippedNodes"], 2);
    for key in ["insecure", "ech"] {
        let mut bad = valid.clone();
        bad["tls"][key] = json!(true);
        cfg["sourceBodies"]["src"] = json!(body(json!([bad])));
        assert!(Core::validate(&cfg.to_string()).is_err());
    }
}

#[test]
fn stale_group_members_and_region_labels_are_resolved_on_refresh() {
    let cfg = json!({"version":1, "appProfile":{"version":1,"groups":[
        {"name":"HK","type":"select","members":["missing"],"initial":"missing","filter":"^(?!.*剩余).*港$","sources":["sub"]},
        {"name":"empty","type":"select","members":["missing"]},
        {"name":"nested","type":"url-test","members":["HK","DIRECT"]}],
        "subscriptions":[{"id":"sub","name":"Source"}]},
        "sourceBodies":{"sub":"proxies:\n - {name: 香港, type: trojan, server: 127.0.0.1, port: '443', password: p, tfo: false, client-fingerprint: chrome}\n - {name: 落地, type: trojan, server: localhost, port: 443, password: p, dialer-proxy: 香港}\n - {name: bad, type: trojan, server: localhost, port: 443, password: p, skip-cert-verify: true}"},
        "allowPartialSources":true, "rules":"MATCH,HK"});
    let core = Core::start(&cfg.to_string()).unwrap();
    assert!(core.select("HK", "香港 · sub").is_ok());
    assert!(core.select("HK", "落地 · sub").is_err());
    assert!(core.select("empty", "REJECT").is_ok());
    let status: serde_json::Value = serde_json::from_str(&core.status().unwrap()).unwrap();
    assert_eq!(status["skippedNodes"], 1);
}

#[test]
fn geo_migration_matches_catalog_and_unknown_rules_fail_closed() {
    let mut duplicate = json!({"version":1, "rules":"GEOIP,CN,REJECT", "appProfile":{"version":1, "ruleSets":[
        {"name":"geoip-cn","url":"https://github.com/fly-go-run/approute-rules/raw/release/geoip/cn.txt",
        "behavior":"ipcidr","format":"text","interval":86400}
    ]}});
    Core::validate(&duplicate.to_string()).unwrap();
    duplicate["appProfile"]["ruleSets"][0]["url"] =
        json!("https://github.com/fly-go-run/approute-rules/raw/release/geoip/private.txt");
    assert!(Core::validate(&duplicate.to_string()).is_err());
    let config = |r: &str| json!({"version":1,"rules":r}).to_string();
    let rules="GEOSITE,lan,REJECT-DROP\nGEOIP,CN,DIRECT,no-resolve\nDOMAIN-REGEX,^(?!.*deny).*fixture$,REJECT\nDST-PORT,*,DIRECT";
    let c = Core::start(&config(rules)).unwrap();
    let preview = |host: &str| {
        let raw = c
            .control(&json!({"op":"preview","host":host,"port":443,"network":"tcp"}).to_string())
            .unwrap();
        serde_json::from_str::<serde_json::Value>(&raw).unwrap()["outcome"].clone()
    };
    assert_eq!(preview("service.local"), "reject");
    assert_eq!(preview("ok.fixture"), "reject");
    assert_eq!(preview("deny.fixture"), "direct");
    for bad in [
        "GEOIP,missing,DIRECT",
        "GEOSITE,private,REJECT,unknown",
        "DST-PORT,** ,DIRECT",
    ] {
        assert!(Core::validate(&config(bad)).is_err());
    }
}
