use super::*;
use crate::router::agent::answer;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU16, Ordering},
};

/// Nothing listens on the nodes' ports.
const YAML: &str = r#"
inbound: {redir_port: 7894}
controller: {secret: fixture}
dhcp_leases: /nonexistent/leases
devices:
  - {cidr: 192.0.2.5, name: tv, policy: media}
  - {cidr: 192.0.2.6, name: phone}
  - {cidr: 192.0.2.7, name: box, policy: REJECT}
  - {cidr: 192.0.2.8, name: vault, policy: media, strict: true}
nodes: ['socks5://127.0.0.1:1#one', 'socks5://127.0.0.1:2#two']
groups:
  - {name: media, type: select, members: [one, two, DIRECT]}
  - {name: spare, type: select, members: [two, one]}
use_default_rules: false
rules:
  - DOMAIN,hand.test,REJECT
  - MATCH,one
"#;

struct Router {
    dir: PathBuf,
    core: crate::Core,
}

impl Router {
    fn new(name: &str) -> Self {
        static PORT: AtomicU16 = AtomicU16::new(21500);
        let port = PORT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("rabbo-ctl-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("state/rust")).unwrap();
        let yaml = format!(
            "{YAML}dns: {{listen: '127.0.0.1:{port}'}}\nhome_dir: {}\n",
            dir.join("state").display()
        );
        fs::write(dir.join("config.yaml"), yaml).unwrap();
        Self::start(dir).unwrap()
    }
    /// As `run` and `serve` do, without the listeners.
    fn start(dir: PathBuf) -> Result<Self, String> {
        let path = dir.join("config.yaml");
        let mut cfg = Config::read(&path, None)?;
        let (mut ledger, managed) = Ledger::open(&path, None);
        cfg.managed = managed;
        ledger.recover(&mut cfg);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let loaded = rt.block_on(cfg.prepare(Pass::Load, false, None))?;
        ledger.start_without(loaded.fault.clone());
        let core = crate::Core::start_policy(loaded.policy, None)?;
        let p = core.state.policy.read().unwrap().clone();
        let home = loaded.cfg.home();
        let gateway = Gateway::new(path, loaded.cfg, ledger, &p)?;
        assert!(core.state.gateway.set(Box::new(gateway)).is_ok());
        core.attach_selections_with(
            crate::store::Store::open(home, None)?,
            crate::selections::Legacy::Keep,
        )?;
        of(&core.state).unwrap().settle(&core.state);
        Ok(Self { dir, core })
    }
    /// The process is gone at once; the next one finds its files.
    fn restart(self) -> Self {
        let Self { dir, core } = self;
        drop(core);
        Self::start(dir).unwrap()
    }
    fn gateway(&self) -> &Gateway {
        of(&self.core.state).unwrap()
    }
    fn run<T>(&self, f: impl std::future::Future<Output = T>) -> T {
        self.core.worker().block_on(f)
    }
    fn ask(&self, command: &str, args: Value) -> Value {
        let body = json!({"v":1,"command":command,"args":args}).to_string();
        let p = self.core.state.policy.read().unwrap().clone();
        self.run(answer(
            self.gateway(),
            &self.core.state,
            &p,
            body.as_bytes(),
        ))
    }
    /// A change that has to be kept: its id.
    fn pending(&self, command: &str, args: Value) -> String {
        let got = self.ask(command, args);
        assert_eq!(got["data"]["state"], "pending", "{got}");
        got["data"]["change"].as_str().unwrap().to_owned()
    }
    fn keep(&self, id: &str) {
        let got = self.ask("keep", json!({"change":id}));
        assert_eq!(got["data"]["state"], "kept", "{got}");
    }
    fn revert(&self, id: &str) -> Value {
        let got = self.ask("revert", json!({"change":id}));
        assert_eq!(got["data"]["state"], "reverted", "{got}");
        got["data"]["conflicts"].clone()
    }
    fn code(&self, command: &str, args: Value) -> String {
        let got = self.ask(command, args);
        got["error"]["code"].as_str().unwrap_or("ok").to_owned()
    }
    fn file(&self) -> Value {
        serde_json::from_slice(&fs::read(self.dir.join("managed.json")).unwrap()).unwrap()
    }
    fn custom(&self) -> Vec<String> {
        let rules = self.ask("rules", json!({}));
        let items = rules["data"]["custom"]["items"].as_array().unwrap().iter();
        items.map(|r| r.as_str().unwrap().to_owned()).collect()
    }
    fn mode(&self) -> String {
        self.gateway().cfg.read().unwrap().mode.clone()
    }
    fn chosen(&self, group: &str) -> String {
        let p = self.core.state.policy.read().unwrap().clone();
        let name = p.groups[group].selected_name().to_owned();
        name
    }
    fn edit(&self, from: &str, to: &str) {
        let path = self.dir.join("config.yaml");
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains(from));
        fs::write(path, text.replace(from, to)).unwrap();
    }
    fn reload(&self, mode: Option<&str>) -> Result<(), String> {
        self.run(self.gateway().reload(&self.core.state, mode, false))
    }
    /// Where a device's unlisted traffic goes: outcomes in the preview.
    fn outcome(&self, device: &str, host: &str) -> String {
        let args = json!({"target":host,"udp":true,"device":device});
        let got = self.ask("why", args);
        let chain = got["data"]["route"]["chain"].as_array().unwrap().last();
        format!(
            "{} {}",
            got["data"]["route"]["outcome"].as_str().unwrap(),
            chain.unwrap().as_str().unwrap()
        )
    }
}

fn wait(mut until: impl FnMut() -> bool) {
    for _ in 0..200 {
        if until() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("it did not happen");
}

fn written(dir: &Path) -> Vec<u8> {
    fs::read(dir.join("config.yaml")).unwrap()
}

#[test]
fn a_change_nobody_keeps_is_taken_back_and_config_yaml_never_changes() {
    let r = Router::new("expiry");
    let before = written(&r.dir);
    let rule = Write::AddRule {
        rule: "DOMAIN,new.test,media".into(),
        at: 1,
    };
    let options = Options {
        dry_run: false,
        window: 1,
    };
    // A dry run answers the same and leaves nothing.
    let dry = Options {
        dry_run: true,
        ..options
    };
    let state = &r.core.state;
    let got = r.run(r.gateway().submit(state, rule.clone(), dry)).unwrap();
    assert_eq!(
        got["changes"]["items"],
        json!([{"kind":"rule","from":null,"to":"DOMAIN,new.test,media"}])
    );
    assert!(got["change"].is_null() && !r.dir.join("managed.json").exists());

    // `submit` starts the countdown on the core's own runtime.
    let task = r.run(async {
        let state = state.clone();
        let task =
            tokio::spawn(async move { of(&state).unwrap().submit(&state, rule, options).await });
        task.await.unwrap()
    });
    let got = task.unwrap();
    let id = got["change"].as_str().unwrap();
    let file = r.file();
    assert_eq!(file["change"]["id"], id);
    assert_eq!(file["rules"], json!(["DOMAIN,new.test,media"]));
    let mode = fs::metadata(r.dir.join("managed.json")).unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    assert_eq!(r.custom()[0], "DOMAIN,new.test,media");
    let status = r.ask("status", json!({}));
    assert_eq!(status["data"]["change"]["id"], id);

    wait(|| r.file()["change"].is_null());
    assert_eq!(r.custom(), ["DOMAIN,hand.test,REJECT", "MATCH,one"]);
    assert_eq!(r.file()["rules"], json!([]));
    assert_eq!(r.revert(id), json!([]));
    assert_eq!(r.code("keep", json!({"change":id})), "conflict");
    assert_eq!(written(&r.dir), before);
}

#[test]
fn a_restart_takes_back_what_was_not_kept() {
    let mut r = Router::new("restart");
    let before = written(&r.dir);
    let kept = r.pending("rule add", json!({"rule":"DOMAIN,kept.test,REJECT"}));
    r.keep(&kept);

    r.pending("mode", json!({"mode":"global"}));
    assert_eq!(r.mode(), "global");
    r = r.restart();
    assert_eq!(r.mode(), "rule");
    let mode = fs::read_to_string(r.dir.join("state/rust/outbound-mode")).unwrap();
    assert_eq!(mode, "rule\n");
    assert!(r.file()["change"].is_null());

    r.pending("use", json!({"group":"media","member":"two"}));
    assert_eq!(r.chosen("media"), "two");
    r = r.restart();
    assert_eq!(r.chosen("media"), "one");

    r.pending(
        "device set",
        json!({"device":"phone","policy":"proxy","target":"spare","strict":"on"}),
    );
    r.edit("DOMAIN,hand.test,REJECT", "DOMAIN,hand2.test,REJECT");
    r = r.restart();
    assert_eq!(r.file()["devices"], json!([]));
    // What was kept, and what the owner edited, is still there.
    assert_eq!(
        r.custom(),
        [
            "DOMAIN,kept.test,REJECT",
            "DOMAIN,hand2.test,REJECT",
            "MATCH,one"
        ]
    );
    let id = r.pending("undo", json!({"change":kept}));
    r.keep(&id);
    assert_eq!(r.custom().len(), 2);
    assert_eq!(r.code("undo", json!({"change":kept})), "not_found");
    r.edit("hand2.test", "hand.test");
    assert_eq!(written(&r.dir), before);
}

#[test]
fn an_undo_leaves_what_others_changed_meanwhile() {
    let r = Router::new("meanwhile");
    // Another item: the mode, a hand-written rule, and a rule put into
    // managed.json beside the one that waits.
    let id = r.pending("rule add", json!({"rule":"DOMAIN,new.test,media"}));
    r.reload(Some("global")).unwrap();
    r.edit("DOMAIN,hand.test,REJECT", "DOMAIN,mine.test,REJECT");
    let mut file = r.file();
    file["rules"] = json!(["DOMAIN,new.test,media", "DOMAIN,also.test,media"]);
    fs::write(r.dir.join("managed.json"), file.to_string()).unwrap();
    r.reload(None).unwrap();
    assert_eq!(r.revert(&id), json!([]));
    assert_eq!(r.mode(), "global");
    assert_eq!(
        r.custom(),
        [
            "DOMAIN,also.test,media",
            "DOMAIN,mine.test,REJECT",
            "MATCH,one"
        ]
    );
    r.reload(Some("rule")).unwrap();

    // The same item: theirs stays, and the answer says so.
    let id = r.pending("mode", json!({"mode":"global"}));
    r.reload(Some("direct")).unwrap();
    assert_eq!(r.revert(&id), json!(["mode"]));
    assert_eq!(r.mode(), "direct");
    r.reload(Some("rule")).unwrap();

    let id = r.pending("use", json!({"group":"media","member":"two"}));
    r.core.state.select("media", "DIRECT").unwrap();
    assert_eq!(r.revert(&id), json!(["choice"]));
    assert_eq!(r.chosen("media"), "DIRECT");

    let id = r.pending(
        "device set",
        json!({"device":"phone","policy":"proxy","target":"spare"}),
    );
    r.edit("name: phone}", "name: phone, policy: REJECT}");
    r.reload(None).unwrap();
    let status = r.ask("status", json!({}));
    let problems = status["data"]["problems"]["items"].as_array().unwrap();
    assert!(problems.iter().any(|p| p["kind"] == "overridden"));
    assert_eq!(r.revert(&id), json!(["device"]));
    assert_eq!(r.outcome("phone", "a.test"), "reject REJECT");

    // managed.json edited by hand and not loaded yet is not written over.
    r.edit("name: phone, policy: REJECT}", "name: phone}");
    r.reload(None).unwrap();
    let id = r.pending("rule add", json!({"rule":"DOMAIN,next.test,media"}));
    let mut file = r.file();
    file["rules"] = json!(["DOMAIN,next.test,media", "DOMAIN,more.test,media"]);
    fs::write(r.dir.join("managed.json"), file.to_string()).unwrap();
    assert_eq!(r.code("keep", json!({"change":id})), "conflict");
    assert_eq!(r.revert(&id), json!([]));
    assert_eq!(r.file()["rules"], json!(["DOMAIN,more.test,media"]));
    assert_eq!(r.custom()[0], "DOMAIN,more.test,media");
    r.edit("name: phone}", "name: phone, policy: REJECT}");

    // A configuration that no longer reads does not stand in the way.
    r.edit("name: phone, policy: REJECT}", "name: phone}");
    r.reload(None).unwrap();
    let id = r.pending("rule add", json!({"rule":"DOMAIN,last.test,media"}));
    r.edit("inbound:", "inbound: [");
    assert!(r.reload(None).is_err());
    assert_eq!(r.revert(&id), json!([]));
    assert!(!r.custom().iter().any(|l| l.contains("last.test")));
}

#[test]
fn a_strict_device_is_never_direct_on_the_way() {
    let r = Router::new("strict");
    let strict = |want: &str| {
        for device in ["vault", "phone"] {
            for host in ["a.test:5000", "7.7.7.7:5000"] {
                assert_eq!(r.outcome(device, host), want, "{device} {host}");
            }
        }
    };
    let set = json!({"device":"phone","policy":"proxy","target":"media","strict":"on"});
    let id = r.pending("device set", set.clone());
    r.revert(&id);
    let id = r.pending("device set", set);
    let broken = r.ask("keep", json!({"change":id}));
    assert_eq!(broken["error"]["code"], "verify_failed");
    strict("proxy one");

    // The owner puts the group on DIRECT while the change waits: closed.
    r.core.state.select("media", "DIRECT").unwrap();
    strict("strict-direct DIRECT");
    // Applied beside the strict device, then taken back: still closed.
    r.revert(&id);
    assert_eq!(r.outcome("vault", "a.test:5000"), "strict-direct DIRECT");
    let id = r.pending("rule add", json!({"rule":"DOMAIN,a.test,DIRECT"}));
    assert_eq!(r.outcome("vault", "a.test:5000"), "strict-direct DIRECT");
    r.revert(&id);
    assert_eq!(r.outcome("vault", "a.test:5000"), "strict-direct DIRECT");
    // Back at a start as well.
    let r = r.restart();
    assert_eq!(r.outcome("vault", "a.test:5000"), "strict-direct DIRECT");
}

#[test]
fn one_change_waits_at_a_time_and_is_kept_only_when_it_works() {
    let r = Router::new("busy");
    let id = r.pending("use", json!({"group":"media","member":"two"}));
    for (command, args) in [
        ("rule add", json!({"rule":"DOMAIN,b.test,REJECT"})),
        ("mode", json!({"mode":"global"})),
    ] {
        let got = r.ask(command, args.clone());
        assert_eq!(got["error"]["code"], "busy", "{got}");
        assert_eq!(got["error"]["change"], id.as_str());
        // A rehearsal is no change.
        let mut dry = args;
        dry["dry-run"] = json!(true);
        assert_eq!(r.ask(command, dry)["ok"], true);
    }
    let early = json!({"change":id,"dry-run":true});
    assert_eq!(r.code("undo", early), "conflict");
    let got = r.ask("keep", json!({"change":id,"verify":["127.0.0.1:1"]}));
    assert_eq!(got["error"]["code"], "verify_failed", "{got}");
    let message = got["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("出口 two") && message.contains("127.0.0.1"),
        "{message}"
    );
    // Still waiting.
    assert_eq!(r.file()["change"]["id"], id.as_str());
    r.revert(&id);
    assert_eq!(r.code("keep", json!({"change":"cnobody"})), "not_found");

    // A group no rule points at is in nobody's way: kept at once.
    let add = json!({"name":"new","member":["one","two"]});
    let got = r.ask("group add", add);
    assert_eq!(
        (&got["data"]["state"], &got["data"]["touchesTraffic"]),
        (&json!("kept"), &json!(false)),
        "{got}"
    );
    let same = r.ask("use", json!({"group":"media","member":"one"}));
    assert_eq!(same["data"], json!({"changed":false}));
}

#[test]
fn what_the_owner_wrote_is_not_edited() {
    let r = Router::new("handwritten");
    for (command, args) in [
        ("rule remove", json!({"rule":"DOMAIN,hand.test"})),
        ("rule move", json!({"rule":"MATCH,one","at":1})),
        ("group edit", json!({"name":"media","add":["spare"]})),
        ("group remove", json!({"name":"media"})),
        ("device set", json!({"device":"tv","policy":"follow"})),
        ("device set", json!({"device":"vault","policy":"block"})),
    ] {
        let got = r.ask(command, args);
        assert_eq!(got["error"]["code"], "conflict", "{command} {got}");
        let hint = got["error"]["hint"].as_str().unwrap();
        assert!(hint.contains("config.yaml"), "{hint}");
    }
    for (command, args) in [
        ("rule add", json!({"rule":"MATCH,media"})),
        ("rule add", json!({"rule":"NOPE,x,media"})),
        ("rule add", json!({"rule":"RULE-SET,none,media"})),
        (
            "rule add",
            json!({"rule":"DOMAIN,a.test,REJECT\nMATCH,one"}),
        ),
        ("group add", json!({"name":"media","member":["one"]})),
        ("group edit", json!({"name":"节点选择","add":["one"]})),
    ] {
        assert_eq!(r.code(command, args.clone()), "invalid_rule", "{args}");
    }
    let unknown = json!({"rule":"DOMAIN,a.test,nowhere"});
    assert_eq!(r.code("rule add", unknown), "not_found");
    assert!(!r.dir.join("managed.json").exists());
}

#[test]
fn the_owner_makes_the_changes_that_need_a_yes() {
    let r = Router::new("owner");
    // A group of a command's own, which the rules reach.
    r.ask(
        "group add",
        json!({"name":"auto","type":"url-test","member":["one","two"]}),
    );
    let dead = r.pending("rule add", json!({"rule":"DOMAIN,auto.test,auto"}));
    r.revert(&dead);
    let quiet = json!({"device":"192.0.2.20","policy":"block"});
    r.keep(&r.pending("device set", quiet));
    assert_eq!(r.outcome("192.0.2.20", "a.test"), "reject REJECT");
    for (command, args, why) in [
        ("mode", json!({"mode":"direct"}), "goes_direct"),
        (
            "use",
            json!({"group":"media","member":"DIRECT"}),
            "goes_direct",
        ),
        (
            "group edit",
            json!({"name":"auto","add":["DIRECT"]}),
            "goes_direct",
        ),
        (
            "device set",
            json!({"device":"phone","policy":"direct"}),
            "goes_direct",
        ),
        (
            "device set",
            json!({"device":"phone","policy":"proxy","target":"DIRECT"}),
            "goes_direct",
        ),
        // The same by way of a rule.
        (
            "rule add",
            json!({"rule":"SRC-IP-CIDR,192.0.2.6/32,DIRECT"}),
            "goes_direct",
        ),
        (
            "rule add",
            json!({"rule":"NETWORK,tcp,DIRECT"}),
            "goes_direct",
        ),
        (
            "rule add",
            json!({"rule":"IP-CIDR,0.0.0.0/0,DIRECT"}),
            "goes_direct",
        ),
        (
            "device set",
            json!({"device":"192.0.2.20","policy":"follow"}),
            "less_strict",
        ),
    ] {
        let mut dry = args.clone();
        let got = r.ask(command, args);
        assert_eq!(
            got["error"]["code"], "needs_confirmation",
            "{command} {got}"
        );
        dry["dry-run"] = json!(true);
        let got = r.ask(command, dry);
        assert_eq!(
            got["data"]["needsConfirmation"],
            json!([why]),
            "{command} {got}"
        );
    }
    // A group standing on DIRECT is no way around it.
    r.core.state.select("media", "DIRECT").unwrap();
    let set = json!({"device":"phone","policy":"proxy","target":"media"});
    assert_eq!(r.code("device set", set), "needs_confirmation");
    for command in ["node add", "sub add", "sub edit", "ruleset remove"] {
        let got = r.ask(command, json!({"url":"https://a.test/token"}));
        assert_eq!(got["error"]["code"], "needs_confirmation");
        assert!(!got.to_string().contains("token"));
    }
    assert!(r.gateway().ledger.lock().unwrap().change.is_none());
    // One destination sent direct is an ordinary rule (D2).
    r.pending("rule add", json!({"rule":"DOMAIN,a.test,DIRECT"}));
}

#[test]
fn undoing_strict_mode_is_the_owners_too() {
    let r = Router::new("undo");
    let mut file = json!({"version":1,"devices":[{"address":"192.0.2.6","policy":"DIRECT"}]});
    fs::write(r.dir.join("managed.json"), file.to_string()).unwrap();
    r.reload(None).unwrap();
    let id = r.pending("device set", json!({"device":"phone","policy":"block"}));
    r.keep(&id);
    let got = r.ask("undo", json!({"change":id}));
    assert_eq!(got["error"]["code"], "needs_confirmation", "{got}");
    // The owner does it by hand: the history stays, and then it is undone.
    file = r.file();
    file["devices"] = json!([]);
    fs::write(r.dir.join("managed.json"), file.to_string()).unwrap();
    r.reload(None).unwrap();
    assert_eq!(r.code("undo", json!({"change":id})), "conflict");
}

/// A reload that waits for a download must not hold up an undo.
#[test]
fn an_undo_goes_ahead_of_a_reload_that_downloads() {
    // The node takes the download's connection and never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let r = Router::new("urgent");
    let port = silent.local_addr().unwrap().port();
    r.edit(
        "socks5://127.0.0.1:1#one",
        &format!("socks5://127.0.0.1:{port}#one"),
    );
    r.reload(None).unwrap();
    let id = r.pending("rule add", json!({"rule":"DOMAIN,new.test,media"}));
    let source = "{id: far, name: far, url: 'https://far.test/list', interval: 3600}";
    r.edit(
        "use_default_rules:",
        &format!("subscriptions: [{source}]\nuse_default_rules:"),
    );
    let state = r.core.state.clone();
    let reload = r.core.worker().spawn(async move {
        let gateway = of(&state).unwrap();
        gateway.reload(&state, None, false).await
    });
    wait(|| r.gateway().updates.try_lock().is_err());
    std::thread::sleep(Duration::from_millis(200));
    let start = std::time::Instant::now();
    assert_eq!(r.revert(&id), json!([]));
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(!reload.is_finished());
    reload.abort();
}

#[test]
fn managed_items_stand_before_the_written_rules() {
    let r = Router::new("overlay");
    r.ask("group add", json!({"name":"mine","member":["two"]}));
    let id = r.pending("rule add", json!({"rule":"domain,hand.test,Mine"}));
    assert_eq!(r.custom()[0], "domain,hand.test,mine");
    assert_eq!(r.ask("rules", json!({}))["data"]["managed"], 1);
    assert_eq!(r.outcome("phone", "hand.test:5000"), "proxy two");
    // A device's own policy still goes first.
    assert_eq!(r.outcome("box", "hand.test"), "reject REJECT");
    assert_eq!(r.code("group remove", json!({"name":"mine"})), "busy");
    r.gateway().ledger.lock().unwrap().change = None;
    assert_eq!(
        r.code("group remove", json!({"name":"mine"})),
        "invalid_rule"
    );
    drop(id);

    // A name the owner takes: refused, and the policy in effect stays.
    r.edit("name: spare,", "name: mine,");
    let refused = r.reload(None).unwrap_err();
    assert!(refused.contains("managed.json"), "{refused}");
    assert_eq!(r.outcome("phone", "hand.test:5000"), "proxy two");
    // A target that goes away closes, it does not fall through.
    r.edit("name: mine,", "name: spare,");
    let mut file = r.file();
    file["groups"] = json!([]);
    fs::write(r.dir.join("managed.json"), file.to_string()).unwrap();
    r.reload(None).unwrap();
    assert_eq!(r.outcome("phone", "hand.test"), "reject REJECT");
}

fn check(dir: &Path) -> Result<(), String> {
    let config = dir.join("config.yaml");
    let args = ["-config".into(), config.into(), "-check".into()];
    crate::router::run(args.into_iter())
}

/// Everything that would write the file is refused, and it stays as it is.
fn refuses(r: &Router, raw: &[u8]) {
    for (command, args) in [
        ("rule add", json!({"rule":"DOMAIN,b.test,REJECT"})),
        (
            "rule add",
            json!({"rule":"DOMAIN,b.test,REJECT","dry-run":true}),
        ),
        ("device set", json!({"device":"phone","policy":"block"})),
        ("use", json!({"group":"media","member":"two"})),
        ("mode", json!({"mode":"global"})),
        ("keep", json!({"change":"c234567"})),
        ("undo", json!({"change":"c234567"})),
    ] {
        let got = r.ask(command, args);
        assert_eq!(got["error"]["code"], "conflict", "{command} {got}");
        let hint = got["error"]["hint"].as_str().unwrap();
        assert!(hint.contains("managed.json"), "{hint}");
    }
    // The Web UI's own switch goes on, without the file.
    r.reload(Some("global")).unwrap();
    r.reload(Some("rule")).unwrap();
    assert!(r.reload(None).unwrap_err().contains("managed.json"));
    r.gateway().settle(&r.core.state);
    assert_eq!(fs::read(r.dir.join("managed.json")).unwrap(), raw);
}

fn fault(r: &Router) -> Option<String> {
    let status = r.ask("status", json!({}));
    let problems = status["data"]["problems"]["items"].as_array().unwrap();
    let found = problems.iter().find(|p| p["kind"] == "managed")?;
    Some(found["text"].as_str().unwrap().to_owned())
}

#[test]
fn a_damaged_file_does_not_keep_the_router_from_starting() {
    let mut r = Router::new("damaged");
    let id = r.pending("rule add", json!({"rule":"DOMAIN,kept.test,REJECT"}));
    r.keep(&id);
    let file = r.dir.join("managed.json");
    let good = fs::read(&file).unwrap();
    for raw in [
        &good[..good.len() / 2],
        b"\0\0\0\0",
        b"",
        b"{\"version\":9}",
    ] {
        fs::write(&file, raw).unwrap();
        check(&r.dir).unwrap();
        r = r.restart();
        assert!(fault(&r).unwrap().contains("没有生效"));
        assert_eq!(r.custom(), ["DOMAIN,hand.test,REJECT", "MATCH,one"]);
        refuses(&r, raw);
    }
    fs::write(&file, &good).unwrap();
    r.reload(None).unwrap();
    assert_eq!(fault(&r), None);
    assert_eq!(r.custom()[0], "DOMAIN,kept.test,REJECT");
    assert_eq!(fs::read(&file).unwrap(), good);
    r.pending("undo", json!({"change":id}));
}

#[test]
fn an_unreadable_mode_means_rule_mode() {
    let mut r = Router::new("mode-damaged");
    let file = r.dir.join("state/rust/outbound-mode");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, b"glo\xff\xfe").unwrap();
    r = r.restart();
    assert_eq!(r.custom(), ["DOMAIN,hand.test,REJECT", "MATCH,one"]);
}

#[test]
fn a_group_the_owner_named_alike_costs_the_rules_not_the_devices() {
    let mut r = Router::new("alike");
    r.ask("group add", json!({"name":"mine","member":["two"]}));
    let mut file = r.file();
    file["rules"] = json!(["DOMAIN,kept.test,mine"]);
    file["devices"] = json!([
        {"address":"192.0.2.6","policy":"media","strict":true},
        {"address":"192.0.2.9","policy":"mine","strict":true},
    ]);
    fs::write(r.dir.join("managed.json"), file.to_string()).unwrap();
    r.reload(None).unwrap();
    r.pending("mode", json!({"mode":"global"}));
    let raw = fs::read(r.dir.join("managed.json")).unwrap();

    r.edit("name: spare,", "name: mine,");
    check(&r.dir).unwrap();
    r = r.restart();
    let text = fault(&r).unwrap();
    assert!(
        text.contains("只有设备策略生效") && text.contains("mine"),
        "{text}"
    );
    // The change that waited is taken back all the same.
    assert_eq!(r.mode(), "rule");
    assert_eq!(r.custom(), ["DOMAIN,hand.test,REJECT", "MATCH,one"]);
    r.core.state.select("media", "DIRECT").unwrap();
    assert_eq!(r.outcome("phone", "a.test:5000"), "strict-direct DIRECT");
    r.core.state.select("media", "one").unwrap();
    refuses(&r, &raw);
    r.edit("name: mine,", "name: spare,");
    // The mode the owner chose meanwhile is not the change's any more.
    r.reload(Some("global")).unwrap();
    r.reload(None).unwrap();
    assert_eq!((fault(&r), r.mode()), (None, "global".into()));
    r.reload(Some("rule")).unwrap();
    assert_eq!(r.custom()[0], "DOMAIN,kept.test,mine");
    assert!(r.file()["change"].is_null());
    r.pending("rule add", json!({"rule":"DOMAIN,b.test,REJECT"}));
}

#[test]
fn a_waiting_change_in_a_repaired_file_is_taken_back() {
    let r = Router::new("repaired");
    r.pending("rule add", json!({"rule":"DOMAIN,new.test,media"}));
    let file = r.dir.join("managed.json");
    let good = fs::read(&file).unwrap();
    fs::write(&file, "{").unwrap();
    let r = r.restart();
    assert!(fault(&r).is_some());
    fs::write(&file, good).unwrap();
    r.reload(None).unwrap();
    assert_eq!(r.custom(), ["DOMAIN,hand.test,REJECT", "MATCH,one"]);
    assert_eq!(
        (&r.file()["change"], &r.file()["rules"]),
        (&Value::Null, &json!([]))
    );
}

#[test]
fn an_error_of_config_yaml_still_refuses_the_start() {
    let r = Router::new("own-error");
    r.ask("group add", json!({"name":"mine","member":["two"]}));
    r.edit("MATCH,one", "MATCH,nowhere");
    let Router { dir, core } = r;
    drop(core);
    let own = {
        let hidden = dir.join("hidden");
        fs::rename(dir.join("managed.json"), &hidden).unwrap();
        let own = check(&dir).unwrap_err();
        fs::rename(hidden, dir.join("managed.json")).unwrap();
        own
    };
    assert_eq!(check(&dir).unwrap_err(), own);
    // Both at fault: the owner hears of his own.
    let yaml = String::from_utf8(written(&dir)).unwrap();
    fs::write(
        dir.join("config.yaml"),
        yaml.replace("name: spare,", "name: mine,"),
    )
    .unwrap();
    assert_eq!(check(&dir).unwrap_err(), own);
    fs::write(dir.join("managed.json"), "{").unwrap();
    assert_eq!(check(&dir).unwrap_err(), own);
    assert_eq!(Router::start(dir).err(), Some(own));
}
