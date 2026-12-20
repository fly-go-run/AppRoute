#![cfg(all(feature = "proxy", unix))]
//! PL2-M1 selection conformance (docs/specs/PL2-control-plane-in-core.md).
//!
//! Every case in `conformance/selections.json` runs under each host profile
//! through the core's one selections component, attached as each host does
//! (`ar_core_start` with a home or sources, the router daemon): a store in
//! the host's directory, sealed on Android with the key its host hands over. A `start` step is a restart on the same
//! store, compiled on it as each host's cold start is
//! (`Core::start_on_store`). `conformance/renames.json` pins `applyRenames`
//! to the macOS app's `NodeRenames.applying` (Tests/NodeRenamesTests.swift
//! reads it too).

use approute_rust::{
    platform::{Platform, Target},
    sources::Store,
    Core,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::ffi::{c_char, CStr, CString};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const PROFILES: [(&str, Target); 4] = [
    ("macos", Target::Macos),
    ("ios", Target::Ios),
    ("android", Target::Android),
    ("router", Target::Router),
];
const FILE: &str = "selections.v2.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cases {
    note: String,
    owners: HashMap<String, String>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    note: String,
    /// An AppRoute profile (group members, chains) every start and apply
    /// uses as it is: a host that never saved the new names.
    profile: Option<Value>,
    steps: Vec<Step>,
}

type Subs = BTreeMap<String, Vec<String>>;
type Choices = BTreeMap<String, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    start: Option<Subs>,
    apply: Option<Subs>,
    groups: Option<Vec<String>>,
    select: Option<Choices>,
    rest: Option<Choices>,
    pending: Option<Choices>,
    selected: Option<Choices>,
    saved: Option<Choices>,
    chains: Option<Value>,
    moves: Option<Value>,
}

fn config(subs: &Subs, groups: &[String], profile: Option<&Value>) -> String {
    let bodies: serde_json::Map<String, Value> = subs
        .iter()
        .map(|(id, nodes)| {
            let body = nodes
                .iter()
                .map(|n| {
                    let (name, port) = n.split_once(':').unwrap();
                    format!("socks5://127.0.0.1:{port}#{name}\n")
                })
                .collect::<String>();
            (id.clone(), json!(body))
        })
        .collect();
    if let Some(profile) = profile {
        return json!({"version":1,"appProfile":profile,"sourceBodies":bodies,"rules":"MATCH,DIRECT"})
            .to_string();
    }
    let groups: Vec<Value> = groups
        .iter()
        .map(|g| json!({"name":g,"type":"select","members":["DIRECT"],"initial":"DIRECT","filter":"."}))
        .collect();
    json!({"version":1,"sourceBodies":bodies,"groups":groups,"rules":"MATCH,DIRECT"}).to_string()
}

fn store(profile: &str, dir: &Path) -> Store {
    let key = [7u8; 32];
    Store::open(dir, (profile == "android").then_some(&key[..])).unwrap()
}

fn control(core: &Core, request: Value) -> Value {
    serde_json::from_str(&core.control(&request.to_string()).unwrap()).unwrap()
}

fn selected(core: &Core) -> HashMap<String, String> {
    control(core, json!({"op":"status"}))["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            (
                g["name"].as_str().unwrap().to_owned(),
                g["selected"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// PUT /proxies/{group} on the core's controller.
fn rest(core: &Core, group: &str, member: &str) -> String {
    let port = core.listen(0, "conformance-secret").unwrap();
    let body = json!({"name":member}).to_string();
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "PUT /proxies/{group} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer conformance-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    reply.lines().next().unwrap_or("").to_owned()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ar-selections-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(case: &Case, profile: &str, target: Target) -> Vec<String> {
    let mut failures = Vec::new();
    let dir = dir(&format!("{profile}-{}", case.name));
    let mut core: Option<Core> = None;
    for (i, step) in case.steps.iter().enumerate() {
        let mut fail =
            |what: String| failures.push(format!("{} / {profile} / step {i}: {what}", case.name));
        let groups = step.groups.clone().unwrap_or_else(|| vec!["pick".into()]);
        if let Some(subs) = &step.start {
            drop(core.take());
            let json = config(subs, &groups, case.profile.as_ref());
            let platform = Platform::for_target(target);
            let c = Core::start_on_store(&json, platform, store(profile, &dir)).unwrap();
            control(&c, json!({"op":"network","online":false,"change":1}));
            core = Some(c);
        }
        let c = core.as_ref().expect("a case starts with a start step");
        if let Some(subs) = &step.apply {
            c.apply(&config(subs, &groups, case.profile.as_ref()))
                .unwrap();
        }
        for (g, m) in step.select.iter().flatten() {
            if let Err(e) = c.select(g, m) {
                fail(format!("select {g}={m}: {e}"));
            }
        }
        for (g, m) in step.rest.iter().flatten() {
            let status = rest(c, g, m);
            if !status.contains(" 204 ") {
                fail(format!("PUT /proxies/{g}: {status}"));
            }
        }
        if let Some(p) = &step.pending {
            let reply = c.control(&json!({"op":"restoreSelections","selections":p}).to_string());
            if reply.is_err() {
                fail(format!("restoreSelections: {reply:?}"));
            }
        }
        let now = selected(c);
        for (g, m) in step.selected.iter().flatten() {
            if now.get(g) != Some(m) {
                fail(format!("{g} selected {:?}, want {m}", now.get(g)));
            }
        }
        if let Some(want) = &step.chains {
            let now = &control(c, json!({"op":"status"}))["chains"];
            if now != want {
                fail(format!("chains {now}, want {want}"));
            }
        }
        if let Some(want) = &step.moves {
            let now = control(c, json!({"op":"nodeRenames"}));
            if now != *want {
                fail(format!("moves {now}, want {want}"));
            }
        }
        if let Some(want) = &step.saved {
            let saved = store(profile, &dir)
                .read(FILE)
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .map(|v| v["selections"].clone());
            if saved.as_ref() != Some(&json!(want)) {
                fail(format!("saved {saved:?}, want {want:?}"));
            }
        }
    }
    let plain = std::fs::read(dir.join(FILE)).unwrap_or_default();
    let sealed = !String::from_utf8_lossy(&plain).contains("selections");
    if !plain.is_empty() && sealed != (profile == "android") {
        failures.push(format!(
            "{} / {profile}: sealed at rest is {sealed}",
            case.name
        ));
    }
    let _ = std::fs::remove_dir_all(&dir);
    failures
}

#[test]
fn selection_cases_under_every_profile() {
    let file: Cases = serde_json::from_str(include_str!("conformance/selections.json")).unwrap();
    assert!(!file.note.is_empty());
    assert_eq!(file.owners.len(), PROFILES.len());
    let mut failures = Vec::new();
    for case in &file.cases {
        assert!(!case.note.is_empty(), "{}", case.name);
        for (profile, target) in PROFILES {
            failures.extend(run(case, profile, target));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameCases {
    note: String,
    cases: Vec<RenameCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameCase {
    name: String,
    profile: Value,
    moves: Value,
    existing: Option<Vec<String>>,
    count: u64,
    result: Value,
}

extern "C" {
    fn ar_document(
        op: *const c_char,
        doc: *const c_char,
        raw: *const c_char,
        pass: *const c_char,
        extra: *const c_char,
        version: *const c_char,
    ) -> *mut c_char;
    fn ar_string_free(s: *mut c_char);
}

fn apply_renames(profile: &Value, moves: &Value, existing: Option<&Vec<String>>) -> Option<Value> {
    let c = |s: String| CString::new(s).unwrap();
    let (op, doc, raw, empty) = (
        c("applyRenames".into()),
        c(profile.to_string()),
        c(moves.to_string()),
        c(String::new()),
    );
    let extra = c(existing.map_or(String::new(), |e| json!(e).to_string()));
    unsafe {
        let out = ar_document(
            op.as_ptr(),
            doc.as_ptr(),
            raw.as_ptr(),
            empty.as_ptr(),
            extra.as_ptr(),
            empty.as_ptr(),
        );
        if out.is_null() {
            return None;
        }
        let value = serde_json::from_str(CStr::from_ptr(out).to_str().unwrap()).ok();
        ar_string_free(out);
        value
    }
}

#[test]
fn apply_renames_matches_the_macos_app() {
    let file: RenameCases = serde_json::from_str(include_str!("conformance/renames.json")).unwrap();
    assert!(!file.note.is_empty());
    for case in &file.cases {
        let out = apply_renames(&case.profile, &case.moves, case.existing.as_ref())
            .unwrap_or_else(|| panic!("{}: refused", case.name));
        assert_eq!(out["count"], case.count, "{}", case.name);
        assert_eq!(out["profile"], case.result, "{}", case.name);
    }
    // Without the existing names every move applies; bad input is refused.
    let case = &file.cases[0];
    let out = apply_renames(&case.profile, &case.moves, None).unwrap();
    assert_eq!(out["profile"], case.result);
    assert_eq!(out["moved"], case.moves);
    assert!(apply_renames(&json!([]), &case.moves, None).is_none());
    assert!(apply_renames(&case.profile, &json!(["x"]), None).is_none());
}
