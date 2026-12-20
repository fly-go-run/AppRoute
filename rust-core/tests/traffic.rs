#![cfg(feature = "proxy")]
//! PL2-M2 today's-traffic conformance (docs/specs/PL2-control-plane-in-core.md).
//!
//! Every case in `conformance/traffic.json` runs under each host profile
//! through `approute_rust::traffic`, the ledger every target shares; the
//! profiles differ only in how their zone reaches it (see the file's note).
//! The case's clock and counter totals are given, never read.

use approute_rust::traffic::{Ledger, Zone, DISTRUST_MS, FILE};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

const PROFILES: [&str; 4] = ["macos", "ios", "android", "router"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    note: String,
    zones: HashMap<String, ZoneSpec>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZoneSpec {
    iana: String,
    posix: String,
    offset: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    note: String,
    zone: String,
    start: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    at: u64,
    op: String,
    #[serde(default)]
    direct: u64,
    #[serde(default)]
    proxy: u64,
    zone: Option<String>,
    wrote: Option<bool>,
    today: Option<Value>,
    days: Option<BTreeMap<String, [u64; 2]>>,
    file: Option<BTreeMap<String, [u64; 2]>>,
}

/// How the profile's host hands this zone to the core.
fn zone(profile: &str, spec: &ZoneSpec, now_ms: u64) -> Zone {
    let now = (now_ms / 1000) as i64;
    match profile {
        "macos" | "ios" => Zone::from_host(&json!({"name": spec.iana, "offset": spec.offset}), now)
            .unwrap()
            .unwrap(),
        "android" => Zone::from_host(&json!(spec.offset), now).unwrap().unwrap(),
        "router" => Zone::posix(&spec.posix).unwrap(),
        _ => unreachable!(),
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ar-traffic-conf-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open(dir: &Path, zone: Zone, now: u64) -> Ledger {
    Ledger::open(
        approute_rust::sources::Store::open(dir, None).unwrap(),
        Some(zone),
        now,
    )
}

fn file_days(dir: &Path) -> BTreeMap<String, [u64; 2]> {
    let store = approute_rust::sources::Store::open(dir, None).unwrap();
    let Some(body) = store.read(FILE) else {
        return BTreeMap::new();
    };
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["version"], 1);
    v["days"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, d)| {
            (
                k.clone(),
                [d["direct"].as_u64().unwrap(), d["proxy"].as_u64().unwrap()],
            )
        })
        .collect()
}

fn run(file: &File, case: &Case, profile: &str) {
    let label = format!("{} / {profile}", case.name);
    let start = chrono::DateTime::parse_from_rfc3339(&case.start)
        .unwrap()
        .timestamp_millis() as u64;
    let home = dir(&format!("{}-{profile}", case.name));
    let mut ledger = open(&home, zone(profile, &file.zones[&case.zone], start), start);
    for (i, step) in case.steps.iter().enumerate() {
        let label = format!("{label} step {i} (at {})", step.at);
        let now = start + step.at * 1000;
        let before = std::fs::read(home.join(FILE)).ok();
        let answer = match step.op.as_str() {
            "sample" => {
                ledger.sample(now, step.direct, step.proxy, false);
                None
            }
            "force" => {
                ledger.sample(now, step.direct, step.proxy, true);
                None
            }
            "read" => Some(ledger.days(now, step.direct, step.proxy)),
            "zone" => {
                let spec = &file.zones[step.zone.as_ref().expect("zone step names a zone")];
                ledger.set_zone(zone(profile, spec, now), now, step.direct, step.proxy);
                None
            }
            "reopen" => {
                ledger.sample(now, step.direct, step.proxy, true);
                let current = zone(profile, &file.zones[&case.zone], now);
                drop(ledger);
                ledger = open(&home, current, now);
                None
            }
            op => panic!("{label}: unknown op {op}"),
        };
        if let Some(wrote) = step.wrote {
            let after = std::fs::read(home.join(FILE)).ok();
            assert_eq!(after != before, wrote, "{label}: wrote");
        }
        let view = answer.unwrap_or_else(|| ledger.view(now));
        if let Some(today) = &step.today {
            assert_eq!(&view["today"], today, "{label}: today");
        }
        if let Some(days) = &step.days {
            let got: BTreeMap<String, [u64; 2]> = view["days"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    (
                        r["date"].as_str().unwrap().to_owned(),
                        [r["direct"].as_u64().unwrap(), r["proxy"].as_u64().unwrap()],
                    )
                })
                .collect();
            assert_eq!(&got, days, "{label}: days");
        }
        if let Some(expected) = &step.file {
            assert_eq!(&file_days(&home), expected, "{label}: file");
        }
    }
    // A case that never wrote never made its directory.
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn traffic_cases_under_every_profile() {
    // Built in: the router suite runs in a container without the source tree.
    let file: File = serde_json::from_str(include_str!("conformance/traffic.json")).unwrap();
    assert!(!file.note.is_empty());
    for case in &file.cases {
        assert!(!case.note.is_empty(), "{}", case.name);
        for profile in PROFILES {
            run(&file, case, profile);
        }
    }
}

/// The router reads its zone from the system each minute; a host's zone is
/// kept until the host reports another. Both count in the same file.
#[test]
fn every_profile_writes_the_same_file() {
    let start = 1_797_523_170_000; // 2026-12-17 23:59:30 in UTC+8
    let spec = ZoneSpec {
        iana: "Asia/Shanghai".into(),
        posix: "CST-8".into(),
        offset: 28800,
    };
    let mut files = Vec::new();
    for profile in PROFILES {
        let home = dir(&format!("same-{profile}"));
        let ledger = open(&home, zone(profile, &spec, start), start);
        ledger.sample(start + 60_000, 600, 60, true);
        files.push(file_days(&home));
        std::fs::remove_dir_all(home).unwrap();
    }
    assert!(files.windows(2).all(|w| w[0] == w[1]), "{files:?}");
    assert_eq!(
        files[0],
        BTreeMap::from([
            ("2026-12-17".to_owned(), [300, 30]),
            ("2026-12-18".to_owned(), [300, 30])
        ])
    );
}

/// A router that boots before NTP reads a clock months behind its file.
/// Neither the boot nor the first samples erase the kept days; what it counts
/// meanwhile waits for the synchronized clock and lands on its day. A clock
/// that stays behind for an hour is believed.
#[test]
fn a_clock_behind_the_kept_days_erases_nothing() {
    let real = 1_797_523_170_000; // 2026-12-17 23:59:30 in UTC+8
    let boot = real - 200 * 86_400_000;
    let shanghai = || Zone::fixed(28800).unwrap();
    let home = dir("clock-behind");
    let ledger = open(&home, shanghai(), real);
    assert!(ledger.sample(real, 0, 100, true));
    drop(ledger);
    let kept = BTreeMap::from([("2026-12-17".to_owned(), [0, 100])]);

    let ledger = open(&home, shanghai(), boot);
    assert!(!ledger.sample(boot + 60_000, 0, 40, true));
    assert!(!ledger.sample(boot + 120_000, 0, 50, true));
    assert_eq!(file_days(&home), kept);
    // NTP: the clock jumps to the next day; the 50 bytes count there.
    let synced = real + 86_400_000;
    assert!(ledger.sample(synced, 0, 80, true));
    assert_eq!(
        file_days(&home),
        BTreeMap::from([
            ("2026-12-17".to_owned(), [0, 100]),
            ("2026-12-18".to_owned(), [0, 80])
        ])
    );
    drop(ledger);

    // No NTP for an hour: the clock is right after all, the later days a clock error.
    let ledger = open(&home, shanghai(), boot);
    let first = boot + 60_000;
    assert!(!ledger.sample(first, 0, 10, true));
    assert!(!ledger.sample(first + DISTRUST_MS - 1, 0, 20, true));
    assert_eq!(file_days(&home).len(), 2);
    assert!(ledger.sample(first + DISTRUST_MS, 0, 30, true));
    let today = chrono::DateTime::from_timestamp_millis((first + DISTRUST_MS + 28_800_000) as i64)
        .unwrap()
        .date_naive()
        .to_string();
    assert_eq!(file_days(&home), BTreeMap::from([(today, [0, 30])]));
    std::fs::remove_dir_all(home).unwrap();
}
