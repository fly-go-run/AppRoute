use super::*;
use crate::router::config::Config;

const YAML: &str = r#"
inbound: {redir_port: 7894}
dns: {listen: '127.0.0.1:11053'}
controller: {secret: fixture}
dhcp_leases: /nonexistent/leases
devices:
  - {cidr: 192.0.2.5, name: tv, policy: DIRECT}
  - {cidr: 192.0.2.6, name: TV}
  - {cidr: 192.0.2.0/24, name: lab, policy: media, strict: true}
strict_destinations: {target: media, domains: [".locked.test"]}
nodes: ['socks5://198.51.100.3:1080#upstream', 'socks5://198.51.100.4:1080#spare']
groups:
  - {name: media, type: select, members: [spare, DIRECT]}
use_default_rules: false
rules:
  - DOMAIN,blocked.test,REJECT
  - DOMAIN,media.test,media
  - DOMAIN,direct.test,DIRECT
  - MATCH,upstream
"#;

fn gateway(name: &str) -> (Gateway, crate::Core, Arc<Policy>) {
    gateway_of(name, YAML)
}
fn gateway_of(name: &str, yaml: &str) -> (Gateway, crate::Core, Arc<Policy>) {
    // The tests run side by side: each core listens on a port of its own.
    static PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(11053);
    let port = PORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let yaml = yaml.replace("127.0.0.1:11053", &format!("127.0.0.1:{port}"));
    let mut cfg: Config = serde_yaml_ng::from_str(&yaml).unwrap();
    cfg.home_dir = std::env::temp_dir().join(format!("rabbo-agent-{name}-{}", std::process::id()));
    cfg.normalize().unwrap();
    let loaded = cfg.compile("rule").unwrap();
    let gateway = Gateway::new(
        "unused".into(),
        loaded.cfg,
        Default::default(),
        &loaded.policy,
    )
    .unwrap();
    let core = crate::Core::start_policy(loaded.policy, None).unwrap();
    let p = core.state.policy.read().unwrap().clone();
    (gateway, core, p)
}

fn run<T>(f: impl std::future::Future<Output = T>) -> T {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.enable_all().build().unwrap().block_on(f)
}

fn cases() -> Value {
    serde_json::from_str(include_str!("../../tests/fixtures/agent_contract.json")).unwrap()
}

/// What the Mac's answers hold as well (AgentContractTests).
#[test]
fn the_shared_contract_holds() {
    let cases = cases();
    for case in cases["clean"].as_array().unwrap() {
        assert_eq!(clean(case[0].as_str().unwrap()), case[1], "{case}");
    }
    for case in cases["targets"].as_array().unwrap() {
        let got = target(case[0].as_str().unwrap());
        match case[1].as_str() {
            Some(host) => assert_eq!(
                got.unwrap(),
                (host.to_owned(), case[2].as_u64().unwrap() as u16)
            ),
            None => assert_eq!(got.unwrap_err().code, "bad_request", "{case}"),
        }
    }
    for case in cases["verdicts"].as_array().unwrap() {
        let steps = case[1].as_array().map(|steps| {
            let step = |s: &Value| json!({"step":s[0],"outcome":s[1]});
            steps.iter().map(step).collect::<Vec<_>>()
        });
        assert_eq!(verdict(case[0].as_str(), steps.as_ref()), case[2], "{case}");
    }
}

#[test]
fn requests_are_checked_before_they_run() {
    let code = |line: &str| request(line.as_bytes()).unwrap_err().code;
    for line in [
        "",
        "nope",
        "[]",
        r#"{"command":"status"}"#,
        r#"{"v":1}"#,
        r#"{"v":1,"command":"status","args":[]}"#,
        r#"{"v":1,"command":"status","args":{"new":1}}"#,
        r#"{"v":1,"command":"why","args":{"target":5}}"#,
        r#"{"v":1,"command":"connections","args":{"limit":"5"}}"#,
    ] {
        assert_eq!(code(line), "bad_request", "{line}");
    }
    assert_eq!(
        code(r#"{"v":2,"command":{"new":"shape"}}"#),
        "version_mismatch"
    );
    for name in ["reboot", "guide", "log"] {
        let line = json!({"v":1,"command":name}).to_string();
        assert_eq!(code(&line), "unknown_command");
    }
    assert_eq!(
        request(br#"{"v":1,"command":"connections"}"#),
        Ok(Query::Connections {
            device: None,
            host: None,
            limit: 50
        })
    );
}

#[test]
fn every_label_finds_its_node() {
    let keys: Vec<String> = [
        "香港 01 · ab12",
        "香港 01 · cd34",
        "日本 01 · ab12",
        "家宽",
        "自动选择 · cd34",
        "自动选择",
    ]
    .map(String::from)
    .to_vec();
    let subs = HashMap::from([
        ("ab12".into(), "极光云".into()),
        ("cd34".into(), "备用".into()),
    ]);
    let names = Names::of(keys.iter(), HashSet::from(["自动选择".into()]), &subs);
    assert_eq!(names.label("日本 01 · ab12"), "日本 01");
    assert_eq!(names.label("香港 01 · ab12"), "香港 01（极光云）");
    for key in &keys {
        let is_group = key == "自动选择";
        for query in [names.label(key), key.clone()] {
            assert_eq!(names.find(&query), Ok((key.as_str(), is_group)), "{query}");
        }
    }
    let twice = names.find("香港 01").unwrap_err();
    assert_eq!(twice.code, "ambiguous");
    assert_eq!(twice.candidates, ["香港 01（极光云）", "香港 01（备用）"]);
    assert_eq!(names.find("香港").unwrap_err().code, "not_found");
}

#[test]
fn answers_hold_the_configuration_without_its_secrets() {
    let (gateway, core, p) = gateway("0");
    let ask = |command: &str, args: Value| {
        let body = json!({"v":1,"command":command,"args":args}).to_string();
        let (gateway, state, p) = (&gateway, &core.state, &p);
        run(answer(gateway, state, p, body.as_bytes()))
    };
    let mut all = String::new();
    for command in [
        "status",
        "nodes",
        "groups",
        "rules",
        "subs",
        "devices",
        "connections",
    ] {
        let got = ask(command, json!({}));
        assert_eq!(got["ok"], true, "{got}");
        all += &got.to_string();
    }
    for secret in ["198.51.100", "1080", "fixture", "://"] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }

    let status = ask("status", json!({}));
    assert_eq!(status["data"]["on"], false);
    assert_eq!(
        status["data"]["problems"]["items"][0]["kind"],
        "notIntercepting"
    );
    let nodes = ask("nodes", json!({}));
    assert_eq!(nodes["data"]["total"], 2);
    let node = &nodes["data"]["items"][0];
    assert_eq!(
        (&node["name"], &node["type"], &node["source"]),
        (&json!("upstream"), &json!("SOCKS5"), &json!("manual"))
    );
    // Nothing listens there; the startup probe may have said so already.
    assert!(node["delay"] != "ok" && node["delayMs"].is_null(), "{node}");
    let rules = ask("rules", json!({}));
    assert_eq!(
        rules["data"]["custom"]["items"][1],
        "DOMAIN,media.test,media"
    );
    assert_eq!(rules["data"]["strict"]["target"], "media");

    let devices = ask("devices", json!({}));
    assert_eq!(
        devices["data"]["items"],
        json!([
            {"name":"tv","address":"192.0.2.5","policy":"direct","target":null,"strict":false,"managed":false},
            {"name":"TV","address":"192.0.2.6","policy":"follow","target":null,"strict":false,"managed":false},
            {"name":"lab","address":"192.0.2.0/24","policy":"proxy","target":"media","strict":true,"managed":false}
        ])
    );
    let twice = ask("connections", json!({"device":"tv"}));
    assert_eq!(twice["error"]["code"], "ambiguous");
    assert_eq!(
        twice["error"]["candidates"],
        json!(["192.0.2.5", "192.0.2.6"])
    );
    let none = ask("connections", json!({"device":"nobody"}));
    assert_eq!(none["error"]["code"], "not_found");
    let _all: Vec<_> = (0..4)
        .map(|_| gateway.probes.try_acquire().unwrap())
        .collect();
    for (command, args) in [
        ("why", json!({"target":"a.test"})),
        ("test", json!({"name":"media"})),
    ] {
        assert_eq!(ask(command, args)["error"]["code"], "busy");
    }
}

#[test]
fn why_follows_the_rules_of_the_device() {
    let (gateway, core, p) = gateway("1");
    let why = |target: &str, device: Option<&str>| {
        let mut args = json!({"target":target,"udp":true});
        if let Some(device) = device {
            args["device"] = json!(device)
        }
        let body = json!({"v":1,"command":"why","args":args}).to_string();
        let (gateway, state, p) = (&gateway, &core.state, &p);
        run(answer(gateway, state, p, body.as_bytes()))["data"].clone()
    };
    let plain = why("media.test:5000", None);
    assert_eq!(
        plain["route"]["chain"],
        json!(["media", "spare"]),
        "{plain}"
    );
    assert_eq!(
        (&plain["verdict"], &plain["device"]),
        (&json!("preview_only"), &Value::Null)
    );
    assert_eq!(why("media.test", None)["route"]["outcome"], "quic-blocked");
    assert_eq!(why("blocked.test", None)["verdict"], "blocked_by_rule");
    let tv = why("media.test:5000", Some("192.0.2.5"));
    assert_eq!(
        (&tv["device"], &tv["route"]["chain"]),
        (&json!("tv"), &json!(["DIRECT"])),
        "{tv}"
    );
    // A strict device whose group stands on DIRECT is closed, as its flows are.
    p.groups["media"].select("DIRECT").unwrap();
    let lab = why("media.test:5000", Some("192.0.2.77"));
    assert_eq!(
        (&lab["device"], &lab["verdict"]),
        (&json!("lab"), &json!("blocked_by_strict")),
        "{lab}"
    );
}

#[test]
fn connections_are_filtered_and_cut() {
    let (gateway, _core, p) = gateway("rows");
    let names = Names::new(&p, &HashMap::new());
    let devices = Devices::new(&gateway, &p);
    let row = |id: u64, ip: &str, host: &str| {
        json!({"id":id,"sourceIP":ip,"sourcePort":4000,"destinationIP":"203.0.113.1","destinationPort":443,
            "host":host,"network":"tcp","start":1_800_000_000_000u64,"rule":"Domain","payload":"media.test",
            "chain":["media · 可回退","spare"],"routeTarget":"media","up":1,"down":2})
    };
    let rows = [
        row(3, "192.0.2.5", "api.media.test"),
        row(2, "192.0.2.9", ""),
        row(1, "198.18.0.9", "other.test"),
    ];
    let ask = |device: Option<&str>, host: Option<&str>, limit| {
        let device = device.map(|d| d.parse().unwrap());
        connections(
            &rows,
            &p,
            &names,
            &devices,
            device,
            host.map(String::from),
            limit,
        )
    };
    let all = ask(None, None, 50);
    assert_eq!(
        all["items"][0],
        json!({"id":"3","device":"tv","address":"192.0.2.5","host":"api.media.test","port":443,
            "network":"tcp","rule":"Domain,media.test","chain":["media","spare"],"up":1,"down":2,
            "start":"2027-01-15T08:00:00Z"})
    );
    assert_eq!(all["items"][1]["device"], "lab");
    assert_eq!(all["items"][1]["host"], "203.0.113.1");
    assert_eq!(all["items"][2]["device"], "198.18.0.9");
    assert_eq!(ask(Some("192.0.2.5"), None, 50)["total"], 1);
    assert_eq!(ask(None, Some("MEDIA"), 50)["total"], 1);
    let cut = ask(None, None, 1);
    assert_eq!(
        (cut["items"].as_array().unwrap().len(), &cut["total"]),
        (1, &json!(3))
    );
}

#[test]
fn a_test_names_the_node_it_measured() {
    // Takes the connection and never answers, so the test stays under way.
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap().to_string();
    let yaml = YAML.replace("198.51.100.4:1080", &address);
    let (_gateway, core, p) = gateway_of("moved", &yaml);
    let names = Names::new(&p, &HashMap::new());
    use std::future::Future;
    let out = run(async {
        let mut measuring = std::pin::pin!(test(&core.state, &p, &names, "media"));
        let waits =
            std::future::poll_fn(|cx| measuring.as_mut().poll(cx).is_pending().into()).await;
        assert!(waits);
        // The group moves on meanwhile, then the node goes away.
        p.groups["media"].select("DIRECT").unwrap();
        drop(server);
        measuring.await.unwrap()
    });
    assert_eq!(out["node"], "spare", "{out}");
    let out = run(test(&core.state, &p, &names, "media")).unwrap();
    assert_eq!(
        (&out["node"], &out["delay"]),
        (&json!("DIRECT"), &json!("unknown"))
    );
}

#[test]
fn rules_are_those_in_effect_not_the_file_on_disk() {
    let file =
        std::env::temp_dir().join(format!("rabbo-agent-profile-{}.json", std::process::id()));
    let profile = |set: &str| {
        let set = json!({"name":set,"behavior":"domain","format":"text",
            "url":"https://github.com/fly-go-run/rabbo-rules/raw/release/geosite/private.txt","interval":86400});
        let group = json!({"name":"media","type":"select","members":["spare","DIRECT"]});
        json!({"version":1,"groups":[group],"ruleSets":[set]}).to_string()
    };
    std::fs::write(&file, profile("first")).unwrap();
    let yaml = format!("{YAML}profile_file: {}\n", file.display());
    let yaml = yaml.replace(
        "  - DOMAIN,direct.test,DIRECT\n",
        "  - RULE-SET,first,DIRECT\n",
    );
    let (gateway, _core, p) = gateway_of("profile", &yaml);
    let names = Names::new(&p, &HashMap::new());
    let before = rules(&gateway, &p, &names)["ruleSets"].clone();
    assert_eq!(before["items"][0]["name"], "first", "{before}");
    for changed in [profile("second"), "broken".into()] {
        std::fs::write(&file, changed).unwrap();
        assert_eq!(rules(&gateway, &p, &names)["ruleSets"], before);
    }
    std::fs::remove_file(&file).unwrap();
}
