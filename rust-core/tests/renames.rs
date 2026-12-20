#![cfg(feature = "proxy")]
use approute_rust::Core;
use serde_json::{json, Value};

fn control(core: &Core, request: Value) -> Value {
    serde_json::from_str(&core.control(&request.to_string()).unwrap()).unwrap()
}

fn profile(name: &str, entry: &str) -> Value {
    json!({
        "version":1,
        "rules":"# 应用策略（由 AppRoute 生成）\nIN-USER,test,Old · origin\n# 应用策略结束\nMATCH,group",
        "appProfile":{"version":1,"subscriptions":[{"id":"origin","name":"Test"}],
            "chains":[{"node":"Old · origin","via":"Via · origin"}],
            "groups":[{"name":"group","type":"select","members":["REJECT","Old · origin"],"initial":"REJECT"}]},
        "sourceBodies":{"origin":format!("socks5://127.0.0.1:9911#{name}\nsocks5://127.0.0.1:9912#{entry}")}
    })
}
#[test]
fn apply_carries_selection_chains_and_policies_to_same_source_successors() {
    // Suspend all probes and use preview only. No connection to the fixtures.
    let core = Core::start(r#"{"version":1,"rules":"MATCH,REJECT"}"#).unwrap();
    control(&core, json!({"op":"network","online":false,"change":1}));
    core.apply(&profile("Old", "Via").to_string()).unwrap();
    core.select("group", "Old · origin").unwrap();
    for (node, entry) in [("New", "Middle"), ("Latest", "Final")] {
        let input = profile(node, entry).to_string();
        core.apply(&input).unwrap();
        core.apply(&input).unwrap();
        for user in ["test", "other"] {
            let v = control(
                &core,
                json!({"op":"preview","host":"end.test","port":443,"network":"tcp","user":user}),
            );
            assert_eq!(v["outcome"], "proxy");
            assert_eq!(
                v["candidateChain"],
                json!([format!("{entry} · origin"), format!("{node} · origin")])
            );
        }
        let summary = control(&core, json!({"op":"desktopSummary"}));
        assert!(summary["renames"]["origin"]
            .as_array()
            .unwrap()
            .contains(&json!({"from":"Old","to":node})));
        assert_eq!(
            control(&core, json!({"op":"policyIssues"}))["missingTargets"],
            json!([])
        );
    }
    core.apply(&profile("Old", "Via").to_string()).unwrap();
    let moves = control(&core, json!({"op":"nodeRenames"}));
    assert!(moves.get("Old · origin").is_none());
}

#[test]
fn endpoint_moves_do_not_guess_or_cross_sources() {
    let cfg = |body: &str, id: &str| {
        json!({"version":1,"sourceBodies":{(id):body},"rules":"MATCH,REJECT"}).to_string()
    };
    for (next, id, moved) in [
        ("socks5://example.TEST:8000#New", "a", Some("New · a")),
        (
            "socks5://example.test:8000#N\nsocks5://example.test:8000#M",
            "a",
            None,
        ),
        (
            "socks5://example.test:8000#n-1\nsocks5://example.test:8000#M",
            "a",
            Some("n-1 · a"),
        ),
        ("socks5://example.test:8000#New", "b", None),
        ("socks5://example.test:8001#New", "a", None),
        ("http://example.test:8000#New", "a", None),
    ] {
        let core = Core::start(&cfg("socks5://example.test:8000#N1", "a")).unwrap();
        core.apply(&cfg(next, id)).unwrap();
        assert_eq!(
            control(&core, json!({"op":"nodeRenames"}))["N1 · a"].as_str(),
            moved
        );
    }
}

#[test]
fn restoring_a_missing_choice_does_not_block_valid_choices_or_relax_strict() {
    let json = r#"{"version":1,"strict":true,"groups":[{"name":"group","type":"select","members":["DIRECT","REJECT"],"initial":"REJECT"}],"rules":"MATCH,group"}"#;
    // Without a store the host's choices cannot be saved: the host keeps them.
    let bare = Core::start(json).unwrap();
    let request = json!({"op":"restoreSelections","selections":{"group":"DIRECT"}});
    assert!(bare.control(&request.to_string()).is_err());
    let dir = std::env::temp_dir().join(format!("ar-renames-restore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = approute_rust::sources::Store::open(&dir, None).unwrap();
    let core =
        Core::start_on_store(json, approute_rust::platform::Platform::current(), store).unwrap();
    control(
        &core,
        json!({"op":"restoreSelections","selections":{"absent":"gone","group":"DIRECT"}}),
    );
    assert_eq!(
        control(
            &core,
            json!({"op":"preview","host":"x.test","port":443,"network":"tcp"})
        )["outcome"],
        "strict-direct"
    );
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}
