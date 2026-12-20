#![cfg(all(feature = "proxy", unix))]
//! PL2-M3 source conformance (docs/specs/PL2-control-plane-in-core.md).
//!
//! Every case in `conformance/sources.json` runs under each host profile
//! through `approute_rust::sources`, the one implementation the router
//! (`router/sources.rs`) and the mobile hosts (`ar_sources_*`) share; the
//! profiles differ only in their store: Android seals subscription bodies
//! with the key its host hands over. Downloads are served by the case, never
//! the network. Cache ages are file times; the backoff reads the case clock.

use approute_rust::sources::{Downloaded, Fetch, Manager, Pass, Store, Subscription, Usage};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

const PROFILES: [&str; 4] = ["macos", "ios", "android", "router"];

fn body(name: &str) -> &'static str {
    match name {
        "good" => "proxies:\n  - {name: a1, type: socks5, server: 127.0.0.1, port: 9000}\n  - {name: a2, type: socks5, server: 127.0.0.1, port: 9001}\n",
        "other" => "proxies:\n  - {name: b1, type: socks5, server: 127.0.0.1, port: 9002}\n",
        "html" => "<!DOCTYPE html><html><body>Sign in</body></html>",
        "empty" => "",
        _ => panic!("unknown body {name}"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    note: String,
    owners: HashMap<String, String>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    note: String,
    subscriptions: Vec<Sub>,
    served: HashMap<String, String>,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Sub {
    id: String,
    interval: i64,
    cache: Option<String>,
    age_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Step {
    at: u64,
    subscriptions: Option<Vec<String>>,
    due: Option<bool>,
    pass: Option<String>,
    ids: Option<Vec<String>>,
    downloads: Option<Vec<String>>,
    left_out: Option<Vec<String>>,
    errors: Option<HashMap<String, Option<String>>>,
    cached: Option<Vec<String>>,
}

fn url(id: &str) -> String {
    format!("https://{id}.example.test/sub")
}

fn id_of(url: &str) -> &str {
    url.strip_prefix("https://")
        .and_then(|s| s.split_once('.'))
        .unwrap()
        .0
}

/// What the case's servers answer; every request is recorded.
struct Served {
    bodies: HashMap<String, String>,
    asked: Mutex<Vec<String>>,
}
impl Fetch for Served {
    fn fetch<'a>(&'a self, url: &'a str) -> Pin<Box<dyn Future<Output = Downloaded> + Send + 'a>> {
        let id = id_of(url).to_owned();
        self.asked.lock().unwrap().push(id.clone());
        let answer = self
            .bodies
            .get(&id)
            .map(|b| (body(b).to_owned(), Usage::default()));
        Box::pin(async move { answer.ok_or(()) })
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ar-sources-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn key(profile: &str) -> Option<[u8; 32]> {
    (profile == "android").then_some([7; 32])
}

fn store(profile: &str, dir: &std::path::Path) -> Store {
    Store::open(dir, key(profile).as_ref().map(|k| &k[..])).unwrap()
}

/// The router's configuration file is its document: it cleans as it
/// commits. Every other host confirms its committed document first.
fn manager(profile: &str, dir: &std::path::Path) -> Manager {
    match profile {
        "router" => Manager::new(store(profile, dir)),
        _ => Manager::deferred(store(profile, dir)),
    }
}

fn subscription(id: &str, interval: i64) -> Subscription {
    Subscription {
        id: id.into(),
        name: id.to_uppercase(),
        url: url(id),
        interval,
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn run(case: &Case, profile: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let mut fail = |step: usize, what: String| {
        failures.push(format!("{} / {profile} / step {step}: {what}", case.name))
    };
    let dir = dir(&format!("{profile}-{}", case.name));
    let manager = manager(profile, &dir);
    let all: Vec<Subscription> = case
        .subscriptions
        .iter()
        .map(|s| subscription(&s.id, s.interval))
        .collect();
    for (s, sub) in case.subscriptions.iter().zip(&all) {
        if let Some(cache) = &s.cache {
            manager
                .store()
                .write(&sub.file(), body(cache).as_bytes())
                .unwrap();
            let at = SystemTime::now() - Duration::from_secs(s.age_secs.unwrap_or(0));
            std::fs::File::options()
                .write(true)
                .open(manager.store().path(&sub.file()))
                .unwrap()
                .set_modified(at)
                .unwrap();
        }
    }
    let served = Served {
        bodies: case.served.clone(),
        asked: Mutex::new(Vec::new()),
    };
    let start = Instant::now();
    for (i, step) in case.steps.iter().enumerate() {
        let now = start + Duration::from_secs(step.at);
        let subs: Vec<Subscription> = match &step.subscriptions {
            Some(ids) => all
                .iter()
                .filter(|s| ids.contains(&s.id))
                .cloned()
                .collect(),
            None => all.clone(),
        };
        if let Some(want) = step.due {
            let got = manager.due(&subs, now);
            if got != want {
                fail(i, format!("due {got}, want {want}"));
            }
        }
        let Some(pass) = &step.pass else { continue };
        let ids = step.ids.clone().unwrap_or_default();
        let pass = match pass.as_str() {
            "load" => Pass::Load,
            "timer" => Pass::Timer,
            "refresh" => Pass::Refresh(&ids),
            p => panic!("unknown pass {p}"),
        };
        served.asked.lock().unwrap().clear();
        let gathered = match block_on(manager.gather(&subs, &[], pass, false, &served, now)) {
            Ok(g) => g,
            Err(e) => {
                fail(i, format!("pass failed: {e}"));
                continue;
            }
        };
        let asked = served.asked.lock().unwrap().clone();
        if let Some(want) = &step.downloads {
            if &asked != want {
                fail(i, format!("downloaded {asked:?}, want {want:?}"));
            }
        }
        if let Some(want) = &step.left_out {
            if &gathered.left_out != want {
                fail(
                    i,
                    format!("left out {:?}, want {want:?}", gathered.left_out),
                );
            }
        }
        // As a host does once the compiled policy is in effect, and once its
        // document is committed.
        block_on(manager.commit(gathered.pending, gathered.bodies, gathered.rules, None)).unwrap();
        if profile != "router" {
            manager.clean(None).unwrap();
        }
        let status = manager.status(now);
        if let Some(want) = &step.errors {
            for (id, want) in want {
                let got = status["subscriptions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| s["id"] == id.as_str())
                    .map(|s| s["error"].as_str().map(str::to_owned));
                if got.as_ref() != Some(want) {
                    fail(i, format!("{id} error {got:?}, want {want:?}"));
                }
            }
        }
        if let Some(want) = &step.cached {
            let got: Vec<&String> = all
                .iter()
                .filter(|s| manager.store().path(&s.file()).exists())
                .map(|s| &s.id)
                .collect();
            if got != want.iter().collect::<Vec<_>>() {
                fail(i, format!("cached {got:?}, want {want:?}"));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    failures
}

fn cases() -> File {
    serde_json::from_str(include_str!("conformance/sources.json")).unwrap()
}

#[test]
fn source_cases_under_every_profile() {
    let file = cases();
    assert!(!file.note.is_empty());
    for p in PROFILES {
        assert!(file.owners.contains_key(p), "{p}: who owns its sources");
    }
    let mut names = HashSet::new();
    let mut failures = Vec::new();
    for case in &file.cases {
        assert!(names.insert(&case.name), "duplicate case {}", case.name);
        assert!(
            !case.note.is_empty(),
            "{}: say why the case exists",
            case.name
        );
        for profile in PROFILES {
            failures.extend(run(case, profile));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// A body saved under one profile reads back after a restart with the same
/// store; Android's is sealed at rest and opens only with its key and under
/// its own name, so a wrong key or a swapped file counts as no cache.
#[test]
fn cache_round_trips_and_android_seals_it() {
    let good = body("good");
    for profile in PROFILES {
        let dir = dir(&format!("{profile}-round-trip"));
        let a = subscription("a", 43200);
        let b = subscription("b", 43200);
        let first = Manager::new(store(profile, &dir));
        first.store().write(&a.file(), good.as_bytes()).unwrap();
        first
            .store()
            .write(&b.file(), body("other").as_bytes())
            .unwrap();
        let raw = std::fs::read(first.store().path(&a.file())).unwrap();
        let plain = raw.windows(7).any(|w| w == b"proxies");
        assert_eq!(plain, key(profile).is_none(), "{profile}: sealed at rest");
        drop(first);

        let nothing = Served {
            bodies: HashMap::new(),
            asked: Mutex::new(Vec::new()),
        };
        let again = Manager::new(store(profile, &dir));
        let g = block_on(again.gather(
            std::slice::from_ref(&a),
            &[],
            Pass::Load,
            false,
            &nothing,
            Instant::now(),
        ))
        .unwrap();
        assert_eq!(g.bodies["a"], good, "{profile}: read back after a restart");
        assert!(
            nothing.asked.lock().unwrap().is_empty(),
            "{profile}: no download"
        );

        if key(profile).is_some() {
            let other = Manager::new(Store::open(&dir, Some(&[8; 32])).unwrap());
            let g = block_on(other.gather(
                std::slice::from_ref(&a),
                &[],
                Pass::Load,
                false,
                &nothing,
                Instant::now(),
            ))
            .unwrap();
            assert_eq!(g.left_out, ["a"], "another key opens nothing");
            let unsealed = Manager::new(Store::open(&dir, None).unwrap());
            let g = block_on(unsealed.gather(
                std::slice::from_ref(&a),
                &[],
                Pass::Load,
                false,
                &nothing,
                Instant::now(),
            ))
            .unwrap();
            assert_eq!(g.left_out, ["a"], "no key opens nothing");
            // b's sealed bytes under a's name: bound to their own name.
            std::fs::copy(again.store().path(&b.file()), again.store().path(&a.file())).unwrap();
            let g = block_on(again.gather(
                std::slice::from_ref(&a),
                &[],
                Pass::Load,
                false,
                &nothing,
                Instant::now(),
            ))
            .unwrap();
            assert_eq!(
                g.left_out,
                ["a"],
                "a file moved to another name opens nothing"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Cleanup removes only the cache files the core names itself, never the
/// host's other files in the same directory.
#[test]
fn cleanup_keeps_files_it_does_not_own() {
    for profile in PROFILES {
        let dir = dir(&format!("{profile}-cleanup"));
        let m = Manager::new(store(profile, &dir));
        let a = subscription("a", 43200);
        let gone = subscription("gone", 43200);
        m.store().write(&a.file(), body("good").as_bytes()).unwrap();
        m.store()
            .write(&gone.file(), body("good").as_bytes())
            .unwrap();
        for name in ["fakeip.v2", "subscription-notahash", "notes.txt"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        let nothing = Served {
            bodies: HashMap::new(),
            asked: Mutex::new(Vec::new()),
        };
        let g = block_on(m.gather(
            std::slice::from_ref(&a),
            &[],
            Pass::Load,
            false,
            &nothing,
            Instant::now(),
        ))
        .unwrap();
        block_on(m.commit(g.pending, g.bodies, g.rules, None)).unwrap();
        assert!(m.store().path(&a.file()).exists(), "{profile}");
        assert!(
            !m.store().path(&gone.file()).exists(),
            "{profile}: unreferenced cache removed"
        );
        for name in ["fakeip.v2", "subscription-notahash", "notes.txt"] {
            assert!(dir.join(name).exists(), "{profile}: {name} kept");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A host that keeps its own document (every target but the router) keeps
/// the cache of the sources a new configuration dropped until it confirms
/// that document: a rollback to the previous one still finds it offline.
/// An emptied document clears the source files, and only those.
#[test]
fn a_host_keeps_the_replaced_cache_until_it_confirms_its_document() {
    for profile in ["macos", "ios", "android"] {
        let dir = dir(&format!("{profile}-deferred"));
        let m = Manager::deferred(store(profile, &dir));
        let (a, b) = (subscription("a", 43200), subscription("b", 43200));
        m.store().write(&a.file(), body("good").as_bytes()).unwrap();
        m.store()
            .write(&b.file(), body("other").as_bytes())
            .unwrap();
        let nothing = Served {
            bodies: HashMap::new(),
            asked: Mutex::new(Vec::new()),
        };
        let pass = |subs: &[Subscription]| {
            let g =
                block_on(m.gather(subs, &[], Pass::Load, false, &nothing, Instant::now())).unwrap();
            assert!(g.left_out.is_empty(), "{profile}: offline from the cache");
            block_on(m.commit(g.pending, g.bodies, g.rules, None)).unwrap();
        };
        pass(&[a.clone(), b.clone()]);
        // B is dropped; the host's commit of that document fails.
        pass(std::slice::from_ref(&a));
        assert!(
            m.store().path(&b.file()).exists(),
            "{profile}: kept until confirmed"
        );
        // Its rollback to the previous document starts offline.
        pass(&[a.clone(), b.clone()]);
        pass(std::slice::from_ref(&a));
        m.clean(None).unwrap();
        assert!(
            !m.store().path(&b.file()).exists(),
            "{profile}: gone once confirmed"
        );
        assert!(m.store().path(&a.file()).exists(), "{profile}");

        for name in ["selections.v2.json", "traffic.v1.json", "fakeip.v2"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        let rules = dir.join("rust-rule-cache");
        std::fs::create_dir_all(&rules).unwrap();
        let rule = rules.join("0".repeat(64));
        std::fs::write(&rule, b"x").unwrap();
        Manager::clear(store(profile, &dir)).unwrap();
        assert!(!m.store().path(&a.file()).exists(), "{profile}: cleared");
        assert!(!rule.exists(), "{profile}: rule cache cleared");
        for name in ["selections.v2.json", "traffic.v1.json", "fakeip.v2"] {
            assert!(dir.join(name).exists(), "{profile}: {name} kept");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
