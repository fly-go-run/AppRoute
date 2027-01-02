//! PL2-M2 (docs/specs/PL2-control-plane-in-core.md): today's traffic, one
//! implementation for every target. The core counts direct and proxy bytes
//! per local day and keeps today and the 30 days before it in
//! `traffic.v1.json` in the host's directory (src/store.rs: a sha256
//! header, an atomic write).
//!
//! - It samples its own counters every 60 s, and whenever a host reads,
//!   stops it or reports a network event; it writes only when a count
//!   changed, at most once per 30 s (the router, on flash: once per 15
//!   min, `attach`), except that a stop, a sleep (an offline `network`
//!   request) and any network change write at once. An iOS extension
//!   killed by jetsam loses at most the last 60 s. A read
//!   only counts. The counters and the clock are read under the ledger's
//!   lock, so samplers account in the order they read; the file is
//!   written outside it, never on an I/O worker, newest state last. A
//!   stopped core's ledger counts and writes nothing more.
//! - The day boundary is the host's zone (`timeZone` in the start
//!   configuration or a `network` request: zone.rs); without one, the
//!   system's, read again every minute (the router, PL2 D4); without
//!   either, UTC+8.
//! - Midnight: the bytes between two samples that lie on either side of a
//!   local midnight are split in proportion to the time on each side. A
//!   longer gap than two ticks (a suspended process, a clock that jumped)
//!   counts for the day of the later sample. No byte is dropped.
//! - A clock more than two days behind the newest day kept (a router
//!   before NTP) is not trusted for an hour, by its own reckoning: nothing
//!   is counted or pruned meanwhile, and the bytes wait in the totals for
//!   the first sample on a trusted clock (a long gap: the later day). A
//!   clock still behind after the hour is taken as right; the days ahead
//!   of it then go as a clock error. The router has no clock battery:
//!   there a clock before `ROUTER_SINCE` (1970, until NTP answers) is never
//!   believed, however long it lasts and with no day kept yet either.
//! - Migration: the Apple hosts' `traffic.json` beside it (the same days
//!   in plain JSON, from before PL2-M2) is merged in, each column keeping
//!   the larger value, and deleted once the merged days are written; a
//!   device that ran the first PL2-M2 build (which kept it) has nothing
//!   left to merge. One that cannot be read, or a `traffic.v1.json` that
//!   cannot be written, keeps it. The router's core home never had one.
//!   Android hands its one remembered day in through
//!   `{"op":"importTraffic"}`, which fails unless the day is written.
mod zone;

pub use zone::Zone;

use crate::store::Store;
use chrono::{DateTime, NaiveDate};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs, io,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

pub const FILE: &str = "traffic.v1.json";
const LEGACY: &str = "traffic.json";
/// Today and this many days before it are kept.
pub const KEPT_DAYS: i64 = 30;
pub const TICK: Duration = Duration::from_secs(60);
pub const WRITE_INTERVAL_MS: u64 = 30_000;
/// After a zone change the local date may run up to two days ahead of the
/// last one counted; a day further ahead is a clock error and goes.
const AHEAD_DAYS: i64 = 2;
/// How long a clock behind the kept days waits for NTP before it is
/// believed (ms).
pub const DISTRUST_MS: u64 = 3_600_000;
/// 2026-12-17, the day before the router first kept this ledger (days since
/// 1970): none of its days can lie before it.
pub const ROUTER_SINCE: i64 = 20_804;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day {
    pub direct: u64,
    pub proxy: u64,
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u8,
    days: BTreeMap<String, Day>,
}

/// The Apple hosts' file (RustDailyTraffic): signed counts in plain JSON.
#[derive(Deserialize)]
struct Legacy {
    version: u8,
    days: BTreeMap<String, LegacyDay>,
}
#[derive(Deserialize)]
struct LegacyDay {
    #[serde(default)]
    direct: i64,
    #[serde(default)]
    proxy: i64,
}

pub struct Ledger {
    store: Store,
    inner: Mutex<Inner>,
    /// Held across a write, never with `inner`: the change last written.
    /// Writes go out one at a time and an older state never replaces a
    /// newer one; counting never waits on the disk.
    disk: Mutex<u64>,
    /// The least spacing of unforced writes (ms).
    every: u64,
}

struct Inner {
    zone: Zone,
    /// The zone came from the host: never replaced by the system's.
    from_host: bool,
    /// When the system zone was last read (ms), for a zone not from the host.
    zone_read: Option<u64>,
    warned: bool,
    /// By local day number (days since 1970-01-01).
    days: BTreeMap<i64, Day>,
    /// No day before this one is ever counted (`counting_since`).
    since: i64,
    /// The last sample: wall time (ms) and the core's direct and proxy totals.
    last: (u64, u64, u64),
    /// When the clock was first seen behind the kept days (its own ms).
    behind: Option<u64>,
    /// When a write last began (ms), for the spacing (`Ledger::every`).
    written: Option<u64>,
    /// Bumped by every change to `days`; `saved`: the one last written.
    changes: u64,
    saved: u64,
    /// False for a file of a later version: counted, never overwritten.
    writable: bool,
    /// The core stopped: its last state is written, nothing follows.
    closed: bool,
}

fn date(day: i64) -> String {
    DateTime::from_timestamp(day * 86400, 0)
        .unwrap_or_default()
        .date_naive()
        .to_string()
}

fn day_number(date: &str) -> Option<i64> {
    let d = NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    (date.len() == 10).then(|| {
        d.and_hms_opt(0, 0, 0)
            .unwrap_or_default()
            .and_utc()
            .timestamp()
            .div_euclid(86400)
    })
}

impl Ledger {
    /// Opens the ledger in `store`'s directory. `zone`: the host's, if it
    /// gave one; otherwise the system's (or UTC+8) is used and re-read every
    /// minute. Counting starts from zero totals at `now_ms`: a new core.
    pub fn open(store: Store, zone: Option<Zone>, now_ms: u64) -> Self {
        let (mut days, writable) = load(&store);
        let old = writable.then(|| legacy(store.dir())).flatten();
        let mut migrated = false;
        for (day, value) in old.iter().flatten() {
            let entry = days.entry(*day).or_default();
            let next = Day {
                direct: entry.direct.max(value.direct),
                proxy: entry.proxy.max(value.proxy),
            };
            migrated |= next != *entry;
            *entry = next;
        }
        let from_host = zone.is_some();
        let mut inner = Inner {
            zone: zone.unwrap_or(Zone::FALLBACK),
            from_host,
            zone_read: None,
            warned: false,
            days,
            since: i64::MIN,
            last: (now_ms, 0, 0),
            behind: None,
            written: None,
            changes: u64::from(migrated),
            saved: 0,
            writable,
            closed: false,
        };
        inner.refresh_zone(now_ms);
        let ledger = Self {
            store,
            inner: Mutex::new(inner),
            disk: Mutex::new(0),
            every: WRITE_INTERVAL_MS,
        };
        let held = !migrated || ledger.save(now_ms, true);
        if held && old.is_some() {
            let _ = crate::desktop::remove_legacy(ledger.store.dir(), LEGACY);
        }
        ledger
    }

    /// Unforced writes at least `ms` apart instead of 30 s.
    pub fn writing_every(mut self, ms: u64) -> Self {
        self.every = ms;
        self
    }

    /// A clock before `day` is wrong, however long it stays there.
    pub fn counting_since(mut self, day: i64) -> Self {
        self.inner.get_mut().unwrap().since = day;
        self
    }

    /// Counts the totals `read` gives: the wall time (ms) and the core's
    /// direct and proxy bytes, read under the lock, so a lower total is
    /// always counting that started again, never a stale reader. Answers
    /// the time read.
    fn count(&self, read: impl FnOnce() -> (u64, u64, u64)) -> u64 {
        let mut s = self.inner.lock().unwrap();
        let (now_ms, direct, proxy) = read();
        if !s.closed {
            s.refresh_zone(now_ms);
            s.account(now_ms, direct, proxy);
        }
        now_ms
    }

    /// Writes what changed since the last write, when `force` or the
    /// spacing (30 s unless `writing_every`) passed since the last one began. The state is taken under the lock;
    /// the disk is written outside it. Answers whether it wrote.
    pub fn save(&self, now_ms: u64, force: bool) -> bool {
        let (body, change) = {
            let mut s = self.inner.lock().unwrap();
            if s.closed || !s.writable || s.changes == s.saved {
                return false;
            }
            if !force && s.written.is_some_and(|t| now_ms.abs_diff(t) < self.every) {
                return false;
            }
            let Some(body) = s.body() else {
                return false;
            };
            s.written = Some(now_ms);
            (body, s.changes)
        };
        self.write(&body, change)
    }

    fn write(&self, body: &[u8], change: u64) -> bool {
        let mut disk = self.disk.lock().unwrap();
        if *disk >= change {
            // A later state is on disk already.
            return false;
        }
        // A failed write stays unsaved and is tried again at the next sample.
        if self.store.write(FILE, body).is_err() {
            drop(disk);
            self.inner.lock().unwrap().written = None;
            return false;
        }
        *disk = change;
        drop(disk);
        let mut s = self.inner.lock().unwrap();
        s.saved = s.saved.max(change);
        true
    }

    /// Counts the core's totals at `now_ms`. Writes when something changed
    /// and either `force` or the spacing passed since the last write. Answers
    /// whether it wrote.
    pub fn sample(&self, now_ms: u64, direct: u64, proxy: u64, force: bool) -> bool {
        self.count(|| (now_ms, direct, proxy));
        self.save(now_ms, force)
    }

    /// The core stopped: counts its last totals and writes them, whatever
    /// the spacing. Nothing is counted or written after this.
    pub fn close(&self, now_ms: u64, direct: u64, proxy: u64) -> bool {
        self.close_with(|| (now_ms, direct, proxy))
    }

    fn close_with(&self, read: impl FnOnce() -> (u64, u64, u64)) -> bool {
        let (body, change) = {
            let mut s = self.inner.lock().unwrap();
            if s.closed {
                return false;
            }
            let (now_ms, direct, proxy) = read();
            s.refresh_zone(now_ms);
            s.account(now_ms, direct, proxy);
            s.closed = true;
            if !s.writable || s.changes == s.saved {
                return false;
            }
            let Some(body) = s.body() else {
                return false;
            };
            (body, s.changes)
        };
        self.write(&body, change)
    }

    /// The host's zone from now on. What came before is counted under the
    /// old one first.
    pub fn set_zone(&self, zone: Zone, now_ms: u64, direct: u64, proxy: u64) {
        self.set_zone_with(zone, || (now_ms, direct, proxy));
    }

    fn set_zone_with(&self, zone: Zone, read: impl FnOnce() -> (u64, u64, u64)) {
        let mut s = self.inner.lock().unwrap();
        let (now_ms, direct, proxy) = read();
        if !s.closed {
            s.account(now_ms, direct, proxy);
        }
        s.zone = zone;
        s.from_host = true;
    }

    /// `{"today":{"date","direct","proxy"},"days":[{"date","direct","proxy"}...]}`:
    /// today's live value, and every kept day with traffic, oldest first.
    /// A read counts; it does not write (the tick does).
    pub fn days(&self, now_ms: u64, direct: u64, proxy: u64) -> Value {
        self.count(|| (now_ms, direct, proxy));
        self.view(now_ms)
    }

    /// The `days` answer as counted so far, without a sample.
    pub fn view(&self, now_ms: u64) -> Value {
        let s = self.inner.lock().unwrap();
        let today = s.zone.day(now_ms);
        let row = |day: i64, d: &Day| json!({"date":date(day),"direct":d.direct,"proxy":d.proxy});
        let rows: Vec<Value> = s
            .days
            .range(today - KEPT_DAYS..=today + AHEAD_DAYS)
            .map(|(day, d)| row(*day, d))
            .collect();
        json!({"today":row(today, &s.days.get(&today).copied().unwrap_or_default()),"days":rows})
    }

    /// Today's direct and proxy bytes, after counting (no write).
    pub fn today(&self, now_ms: u64, direct: u64, proxy: u64) -> Day {
        self.today_with(|| (now_ms, direct, proxy))
    }

    /// `today`, with the clock and totals read under the lock (`read`).
    pub(crate) fn today_with(&self, read: impl FnOnce() -> (u64, u64, u64)) -> Day {
        let now_ms = self.count(read);
        let s = self.inner.lock().unwrap();
        s.days.get(&s.zone.day(now_ms)).copied().unwrap_or_default()
    }

    /// A host's older counts (Android's 今日代理):
    /// `[{"date":"yyyy-MM-dd","direct":n,"proxy":n}]`. Each column keeps the
    /// larger of the two values, so importing twice changes nothing. Days
    /// outside the kept window are ignored. Answers how many days changed;
    /// an error unless a state holding every imported day is written (a
    /// later version's file, a failed write), so the host keeps its copy.
    /// That holds for a retry too: an import whose write failed changed
    /// the days in memory already, and the retry changes none.
    pub fn import(&self, rows: &Value, now_ms: u64) -> Result<usize, String> {
        const INVALID: &str = "invalid traffic days";
        let mut parsed = Vec::new();
        for row in rows.as_array().ok_or(INVALID)? {
            let day = day_number(row["date"].as_str().ok_or(INVALID)?).ok_or(INVALID)?;
            let column = |k: &str| match row.get(k) {
                None => Ok(0),
                Some(v) => v.as_u64().ok_or(INVALID),
            };
            parsed.push((day, column("direct")?, column("proxy")?));
        }
        let mut s = self.inner.lock().unwrap();
        if s.closed {
            return Err("traffic unavailable".into());
        }
        let today = s.zone.day(now_ms);
        let mut changed = 0;
        let mut counted = false;
        for (day, direct, proxy) in parsed {
            if !(today - KEPT_DAYS..=today + AHEAD_DAYS).contains(&day) || direct | proxy == 0 {
                continue;
            }
            counted = true;
            let entry = s.days.entry(day).or_default();
            let next = Day {
                direct: entry.direct.max(direct),
                proxy: entry.proxy.max(proxy),
            };
            if next != *entry {
                *entry = next;
                changed += 1;
            }
        }
        if changed > 0 {
            s.changes += 1;
        }
        // Every state from this change on holds the imported days.
        let holding = s.changes;
        let writable = s.writable;
        drop(s);
        // The host deletes its copy once this succeeds: only when written.
        if counted && !(writable && self.written_since(holding, now_ms)) {
            return Err("cannot save traffic".into());
        }
        Ok(changed)
    }

    /// Whether a state from change `holding` on is on disk, after a forced
    /// write of what is not.
    fn written_since(&self, holding: u64, now_ms: u64) -> bool {
        let written = || *self.disk.lock().unwrap() >= holding;
        written() || {
            self.save(now_ms, true);
            written()
        }
    }
}

impl Inner {
    fn refresh_zone(&mut self, now_ms: u64) {
        if self.from_host
            || self
                .zone_read
                .is_some_and(|t| now_ms.abs_diff(t) < TICK.as_millis() as u64)
        {
            return;
        }
        self.zone_read = Some(now_ms);
        self.zone = system_or_fallback(Zone::system(), &mut self.warned);
    }

    fn add(&mut self, day: i64, direct: u64, proxy: u64) {
        if direct == 0 && proxy == 0 {
            return;
        }
        let d = self.days.entry(day).or_default();
        d.direct = d.direct.saturating_add(direct);
        d.proxy = d.proxy.saturating_add(proxy);
        self.changes += 1;
    }

    /// Whether the clock may count `day`: never before `since`, and not when
    /// it lies more than AHEAD_DAYS behind the newest day kept, unless it has done so for
    /// DISTRUST_MS by its own reckoning.
    fn trusts(&mut self, day: i64, now_ms: u64) -> bool {
        if day < self.since {
            return false;
        }
        let behind = self
            .days
            .last_key_value()
            .is_some_and(|(newest, _)| day < newest - AHEAD_DAYS);
        if !behind {
            self.behind = None;
            return true;
        }
        let first = *self.behind.get_or_insert(now_ms);
        now_ms.saturating_sub(first) >= DISTRUST_MS
    }

    fn account(&mut self, now_ms: u64, direct: u64, proxy: u64) {
        if !self.trusts(self.zone.day(now_ms), now_ms) {
            // Not yet: the bytes stay in the totals for a trusted sample.
            return;
        }
        let (then, d0, p0) = self.last;
        // Totals below the last ones: counting started again from zero.
        let dd = if direct >= d0 { direct - d0 } else { direct };
        let dp = if proxy >= p0 { proxy - p0 } else { proxy };
        self.last = (now_ms, direct, proxy);
        let day = self.zone.day(now_ms);
        let before = self.zone.day(then);
        let span = now_ms.saturating_sub(then);
        if before < day && span <= 2 * TICK.as_millis() as u64 {
            // Split at the local midnight that began `day`.
            let midnight = self.zone.midnight(day, now_ms).clamp(then, now_ms);
            let share =
                |v: u64| (u128::from(v) * u128::from(midnight - then) / u128::from(span)) as u64;
            let (od, op) = (share(dd), share(dp));
            self.add(before, od, op);
            self.add(day, dd - od, dp - op);
        } else {
            self.add(day, dd, dp);
        }
        let len = self.days.len();
        self.days
            .retain(|d, _| (day - KEPT_DAYS..=day + AHEAD_DAYS).contains(d));
        if self.days.len() != len {
            self.changes += 1;
        }
    }

    fn body(&self) -> Option<Vec<u8>> {
        let file = File {
            version: 1,
            days: self.days.iter().map(|(d, v)| (date(*d), *v)).collect(),
        };
        serde_json::to_vec(&file).ok()
    }
}

/// The system's zone, or UTC+8 with one warning.
fn system_or_fallback(system: Option<Zone>, warned: &mut bool) -> Zone {
    system.unwrap_or_else(|| {
        if !std::mem::replace(warned, true) {
            eprintln!("rabbo: system time zone unreadable, counting days in UTC+8");
        }
        Zone::FALLBACK
    })
}

fn parse_days(days: BTreeMap<String, Day>) -> BTreeMap<i64, Day> {
    days.into_iter()
        .filter_map(|(k, v)| Some((day_number(&k)?, v)))
        .collect()
}

/// (days, writable).
fn load(store: &Store) -> (BTreeMap<i64, Day>, bool) {
    let path = store.path(FILE);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (BTreeMap::new(), true),
        _ => {}
    }
    if let Some(body) = store.read(FILE) {
        if let Ok(file) = serde_json::from_slice::<File>(&body) {
            if file.version == 1 {
                return (parse_days(file.days), true);
            }
        }
        // A later version: count in memory, never replace it.
        if serde_json::from_slice::<Value>(&body)
            .is_ok_and(|v| v.get("version").is_some_and(|v| v != 1))
        {
            return (BTreeMap::new(), false);
        }
    }
    // Damaged: keep its bytes beside it, then start again.
    let kept = fs::read(&path).is_ok_and(|bytes| {
        let backup = path.with_extension(format!("corrupt-{}", blake3::hash(&bytes).to_hex()));
        fs::hard_link(&path, &backup).is_ok() || fs::read(&backup).is_ok_and(|b| b == bytes)
    });
    (BTreeMap::new(), kept)
}

fn legacy(dir: &Path) -> Option<BTreeMap<i64, Day>> {
    let bytes = crate::desktop::read(&dir.join(LEGACY), 4 << 20).ok()?;
    let file: Legacy = serde_json::from_slice(&bytes).ok()?;
    (file.version == 1).then(|| {
        file.days
            .into_iter()
            .filter(|(_, v)| v.direct >= 0 && v.proxy >= 0)
            .filter_map(|(k, v)| {
                Some((
                    day_number(&k)?,
                    Day {
                        direct: v.direct as u64,
                        proxy: v.proxy as u64,
                    },
                ))
            })
            .collect()
    })
}

/// Attaches the ledger to a running core: `dir` is the host's private
/// directory (never from a profile or a request). The core's zone is the
/// one its configuration gave, if any. Samples every 60 s on the core's
/// runtime, writing on a blocking worker at most once per 30 s, or as
/// `setup` says (the router's spacing and first day); a stop writes the rest and closes
/// the ledger (engine.rs). A second call keeps the first ledger.
pub(crate) fn attach(
    state: &Arc<crate::engine::State>,
    rt: &tokio::runtime::Handle,
    dir: &Path,
    setup: impl FnOnce(Ledger) -> Ledger,
) -> bool {
    if state.traffic.get().is_some() {
        return true;
    }
    let Ok(store) = Store::open(dir, None) else {
        return false;
    };
    let zone = state.policy.read().ok().and_then(|p| p.time_zone.clone());
    let ledger = Arc::new(setup(Ledger::open(store, zone, crate::control::now())));
    if state.traffic.set(ledger.clone()).is_err() {
        return true;
    }
    let meters = state.meters.clone();
    rt.spawn(async move {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + TICK, TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let (ledger, meters) = (ledger.clone(), meters.clone());
            // The write syncs to disk: off the I/O thread.
            let _ = tokio::task::spawn_blocking(move || {
                let now = ledger.count(|| read(&meters));
                ledger.save(now, false);
            })
            .await;
        }
    });
    true
}

/// The clock and the core's totals, read together under the ledger's lock.
pub(crate) fn read(meters: &crate::metrics::Metrics) -> (u64, u64, u64) {
    let (d, p) = meters.totals();
    (crate::control::now(), d, p)
}

impl crate::engine::State {
    /// A network event: counts the core's totals now and writes whatever
    /// changed at once, on a blocking worker of `rt` (the caller may be an
    /// I/O worker, or hold the policy).
    pub(crate) fn sample_traffic(&self, rt: &tokio::runtime::Handle) {
        if let Some(ledger) = self.traffic.get() {
            let now = ledger.count(|| read(&self.meters));
            let ledger = ledger.clone();
            rt.spawn_blocking(move || ledger.save(now, true));
        }
    }
    /// The core stops: its last count is written here and now.
    pub(crate) fn close_traffic(&self) {
        if let Some(ledger) = self.traffic.get() {
            ledger.close_with(|| read(&self.meters));
        }
    }
    /// The host's zone from now on.
    pub(crate) fn set_time_zone(&self, zone: Zone) {
        if let Some(ledger) = self.traffic.get() {
            ledger.set_zone_with(zone, || read(&self.meters));
        }
    }
    pub(crate) fn traffic_days(&self) -> Option<Value> {
        let ledger = self.traffic.get()?;
        let now = ledger.count(|| read(&self.meters));
        Some(ledger.view(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ar-traffic-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    // 2026-12-17 15:59:30 UTC, 23:59:30 in UTC+8.
    const BEFORE_MIDNIGHT: u64 = 1_797_523_170_000;

    #[test]
    fn compact_traffic_sample_counts_both_directions_without_history() {
        use std::sync::atomic::Ordering::Relaxed;
        let home = dir("sample");
        let core = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        assert!(attach(&core.state, core.worker(), &home, |l| l));
        let meters = &core.state.meters;
        meters.direct.udp_up.store(12, Relaxed);
        meters.proxy.tcp_up.store(44, Relaxed);
        meters.direct.tcp_down.store(101, Relaxed);
        meters.proxy.udp_down.store(21, Relaxed);
        let raw = core.control(r#"{"op":"trafficSample"}"#).unwrap();
        let sample: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            sample,
            serde_json::json!({"up":56,"down":122,"today":65,"todayDirect":113,"selected":null,"auto":null})
        );
        drop(core);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn a_stopped_core_writes_what_it_counted() {
        let home = dir("stop");
        let core =
            crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT","timeZone":28800}"#).unwrap();
        assert!(attach(&core.state, core.worker(), &home, |l| l));
        core.state
            .meters
            .proxy
            .tcp_down
            .fetch_add(700, std::sync::atomic::Ordering::Relaxed);
        core.state
            .meters
            .direct
            .udp_up
            .fetch_add(42, std::sync::atomic::Ordering::Relaxed);
        drop(core);
        let store = Store::open(&home, None).unwrap();
        let file: File = serde_json::from_slice(&store.read(FILE).unwrap()).unwrap();
        let today = date(Zone::fixed(28800).unwrap().day(crate::control::now()));
        assert_eq!(
            file.days[&today],
            Day {
                direct: 42,
                proxy: 700
            }
        );
        fs::remove_dir_all(home).unwrap();
    }

    fn proxy_total(view: &Value) -> u64 {
        view["days"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["proxy"].as_u64().unwrap())
            .sum()
    }

    /// Samplers that read the counters and then wait for the ledger must not
    /// take an earlier, lower total for a restart and count it again.
    #[test]
    fn concurrent_samplers_count_every_byte_once() {
        use std::sync::atomic::Ordering::Relaxed;
        let home = dir("concurrent");
        let core = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        assert!(attach(&core.state, core.worker(), &home, |l| l));
        let state = core.state.clone();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..2000 {
                        state.meters.proxy.tcp_down.fetch_add(1, Relaxed);
                        state.traffic_days().unwrap();
                    }
                });
            }
            scope.spawn(|| {
                for _ in 0..2000 {
                    state.set_time_zone(Zone::fixed(28800).unwrap());
                }
            });
        });
        let view = state.traffic_days().unwrap();
        assert_eq!(proxy_total(&view), 16_000);
        drop(core);
        fs::remove_dir_all(home).unwrap();
    }

    /// A read only counts; a network event writes on a blocking worker, never
    /// on the caller (an I/O worker on the router, or a holder of the policy).
    #[test]
    fn reads_never_write_and_events_write_off_the_caller() {
        let home = dir("events");
        let core = crate::Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        assert!(attach(&core.state, core.worker(), &home, |l| l));
        core.state
            .meters
            .proxy
            .tcp_down
            .fetch_add(500, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(proxy_total(&core.state.traffic_days().unwrap()), 500);
        assert!(!home.join(FILE).exists());
        let ledger = core.state.traffic.get().unwrap().clone();
        // The disk is busy: the event still returns, and so does a read.
        let disk = ledger.disk.lock().unwrap();
        let reply = core
            .state
            .network(&json!({"online":false,"change":1}), core.worker())
            .unwrap();
        assert_eq!(reply["closed"], 0);
        assert_eq!(proxy_total(&core.state.traffic_days().unwrap()), 500);
        assert!(!home.join(FILE).exists());
        drop(disk);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !home.join(FILE).exists() {
            assert!(std::time::Instant::now() < deadline, "never written");
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(core);
        fs::remove_dir_all(home).unwrap();
    }

    /// Writes taken in one order and landing in another keep the newer state;
    /// a stopped core's ledger counts and writes nothing more.
    #[test]
    fn older_states_never_replace_newer_and_a_closed_ledger_stays_closed() {
        let home = dir("order");
        let ledger = Ledger::open(
            Store::open(&home, None).unwrap(),
            Zone::fixed(8 * 3600),
            BEFORE_MIDNIGHT,
        );
        ledger.count(|| (BEFORE_MIDNIGHT, 0, 10));
        let (old, old_change) = {
            let s = ledger.inner.lock().unwrap();
            (s.body().unwrap(), s.changes)
        };
        assert!(ledger.sample(BEFORE_MIDNIGHT + 1000, 0, 20, true));
        let newer = fs::read(home.join(FILE)).unwrap();
        assert!(!ledger.write(&old, old_change));
        assert_eq!(fs::read(home.join(FILE)).unwrap(), newer);
        assert!(ledger.close(BEFORE_MIDNIGHT + 2000, 0, 30));
        let closed = fs::read(home.join(FILE)).unwrap();
        assert!(!ledger.sample(BEFORE_MIDNIGHT + 20_000, 0, 99, true));
        assert!(!ledger.close(BEFORE_MIDNIGHT + 20_000, 0, 99));
        assert_eq!(ledger.today(BEFORE_MIDNIGHT + 20_000, 0, 99).proxy, 30);
        assert_eq!(fs::read(home.join(FILE)).unwrap(), closed);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn a_longer_spacing_holds_unforced_writes() {
        // The router's 15 min (src/router/mod.rs): a stop or a network
        // change still writes at once.
        let home = dir("spacing");
        let every = 15 * 60_000;
        let ledger = Ledger::open(
            Store::open(&home, None).unwrap(),
            Zone::fixed(8 * 3600),
            BEFORE_MIDNIGHT - 3_600_000,
        )
        .writing_every(every);
        let t = BEFORE_MIDNIGHT - 3_000_000;
        assert!(ledger.sample(t, 1, 1, false), "the first count");
        assert!(!ledger.sample(t + 60_000, 2, 2, false), "a minute later");
        assert!(!ledger.sample(t + every - 1, 3, 3, false), "just before");
        assert!(ledger.sample(t + every, 4, 4, false), "15 min later");
        assert!(
            ledger.sample(t + every + 1000, 5, 5, true),
            "a network change"
        );
        assert!(ledger.close(t + every + 2000, 6, 6), "a stop");
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn a_router_clock_in_1970_counts_no_day() {
        let home = dir("boot-clock");
        let open = |now| {
            Ledger::open(Store::open(&home, None).unwrap(), Zone::fixed(28800), now)
                .writing_every(15 * 60_000)
                .counting_since(ROUTER_SINCE)
        };
        assert_eq!(date(ROUTER_SINCE), "2026-12-17");
        // No day kept yet, no NTP for three hours: nothing counted or written.
        let ledger = open(0);
        for minute in 1..=180u64 {
            assert!(!ledger.sample(minute * 60_000, minute, 10 * minute, true));
        }
        let view = ledger.view(180 * 60_000);
        assert_eq!(view["days"], json!([]));
        assert!(!home.join(FILE).exists());
        // NTP answers: what was held belongs to the real day, and only to it.
        assert!(ledger.sample(BEFORE_MIDNIGHT, 181, 1810, false));
        assert_eq!(
            ledger.view(BEFORE_MIDNIGHT)["days"],
            json!([{"date":"2026-12-17","direct":181,"proxy":1810}])
        );
        drop(ledger);
        // With days kept, hours at 1970 do not delete them either.
        let ledger = open(0);
        for minute in 1..=180u64 {
            assert!(!ledger.sample(minute * 60_000, 0, 5 * minute, true));
        }
        ledger.sample(BEFORE_MIDNIGHT + 86_400_000, 0, 1000, true);
        assert_eq!(
            ledger.view(BEFORE_MIDNIGHT + 86_400_000)["days"],
            json!([{"date":"2026-12-17","direct":181,"proxy":1810},
                {"date":"2026-12-18","direct":0,"proxy":1000}])
        );
        fs::remove_dir_all(home).unwrap();
    }

    fn open_at(home: &Path) -> Ledger {
        Ledger::open(
            Store::open(home, None).unwrap(),
            Zone::fixed(8 * 3600),
            BEFORE_MIDNIGHT,
        )
    }

    #[test]
    fn the_apple_hosts_file_is_deleted_once_its_days_are_written() {
        let home = dir("legacy");
        let old = br#"{"version":1,"days":{"2026-12-17":{"direct":5,"proxy":7},"2026-12-16":{"direct":-1,"proxy":2},"bad":{"direct":1,"proxy":1}}}"#;
        fs::write(home.join(LEGACY), old).unwrap();
        let ledger = open_at(&home);
        assert_eq!(
            ledger.today(BEFORE_MIDNIGHT, 0, 0),
            Day {
                direct: 5,
                proxy: 7
            }
        );
        let written = fs::read(home.join(FILE)).unwrap();
        assert!(!home.join(LEGACY).exists());
        // Written before the delete: a new core reads the same days.
        assert_eq!(open_at(&home).today(BEFORE_MIDNIGHT, 0, 0).proxy, 7);
        assert_eq!(fs::read(home.join(FILE)).unwrap(), written);

        // A device that ran the first PL2-M2 build kept the old file beside
        // the new one: the larger counts win, a day only it has comes in.
        fs::write(
            home.join(LEGACY),
            br#"{"version":1,"days":{"2026-12-17":{"direct":1,"proxy":99},"2026-12-15":{"direct":3}}}"#,
        )
        .unwrap();
        let again = open_at(&home);
        assert!(!home.join(LEGACY).exists());
        assert_eq!(
            again.today(BEFORE_MIDNIGHT, 0, 0),
            Day {
                direct: 5,
                proxy: 99
            }
        );
        let days = again.view(BEFORE_MIDNIGHT)["days"].clone();
        assert_eq!(days[0], json!({"date":"2026-12-15","direct":3,"proxy":0}));

        // Nothing left to merge: the old file only goes.
        let migrated = fs::read(home.join(FILE)).unwrap();
        fs::write(
            home.join(LEGACY),
            br#"{"version":1,"days":{"2026-12-17":{"direct":5,"proxy":7}}}"#,
        )
        .unwrap();
        open_at(&home);
        assert!(!home.join(LEGACY).exists());
        assert_eq!(fs::read(home.join(FILE)).unwrap(), migrated);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn the_apple_hosts_file_stays_until_it_can_be_merged() {
        let old = br#"{"version":1,"days":{"2026-12-17":{"direct":5,"proxy":7}}}"#;
        // A later version's file is never replaced, so nothing is merged.
        let home = dir("legacy-future");
        Store::open(&home, None)
            .unwrap()
            .write(FILE, br#"{"version":2,"days":{}}"#)
            .unwrap();
        fs::write(home.join(LEGACY), old).unwrap();
        open_at(&home);
        assert_eq!(fs::read(home.join(LEGACY)).unwrap(), old);
        fs::remove_dir_all(home).unwrap();

        // A store that cannot be written (here its file is a directory).
        let home = dir("legacy-unwritable");
        fs::create_dir(home.join(FILE)).unwrap();
        fs::write(home.join(FILE).join("x"), b"").unwrap();
        fs::write(home.join(LEGACY), old).unwrap();
        let ledger = open_at(&home);
        assert_eq!(ledger.today(BEFORE_MIDNIGHT, 0, 0), Day::default());
        assert_eq!(fs::read(home.join(LEGACY)).unwrap(), old);
        // Once it can be written, the next start merges and deletes.
        fs::remove_dir_all(home.join(FILE)).unwrap();
        assert_eq!(open_at(&home).today(BEFORE_MIDNIGHT, 0, 0).proxy, 7);
        assert!(!home.join(LEGACY).exists());
        fs::remove_dir_all(home).unwrap();

        // An old file that cannot be read is never deleted.
        let home = dir("legacy-unreadable");
        fs::write(home.join(LEGACY), b"{\"version\":1,").unwrap();
        open_at(&home);
        assert!(home.join(LEGACY).exists());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn a_fresh_home_without_an_old_file_stays_empty() {
        let home = dir("fresh");
        let ledger = open_at(&home);
        assert_eq!(ledger.today(BEFORE_MIDNIGHT, 0, 0), Day::default());
        assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn damaged_files_are_kept_and_later_versions_never_replaced() {
        let home = dir("damaged");
        fs::write(home.join(FILE), b"truncated").unwrap();
        let zone = Zone::fixed(0);
        let ledger = Ledger::open(
            Store::open(&home, None).unwrap(),
            zone.clone(),
            BEFORE_MIDNIGHT,
        );
        assert!(ledger.sample(BEFORE_MIDNIGHT, 10, 0, true));
        assert!(fs::read_dir(&home)
            .unwrap()
            .any(|e| fs::read(e.unwrap().path()).unwrap() == b"truncated"));
        let store = Store::open(&home, None).unwrap();
        store.write(FILE, br#"{"version":2,"days":{}}"#).unwrap();
        let before = fs::read(home.join(FILE)).unwrap();
        let future = Ledger::open(Store::open(&home, None).unwrap(), zone, BEFORE_MIDNIGHT);
        assert!(!future.sample(BEFORE_MIDNIGHT, 10, 10, true));
        assert_eq!(future.today(BEFORE_MIDNIGHT, 10, 10).proxy, 10);
        assert_eq!(fs::read(home.join(FILE)).unwrap(), before);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn an_unreadable_system_zone_falls_back_to_utc8_and_warns_once() {
        let mut warned = false;
        let utc = Zone::fixed(0).unwrap();
        assert_eq!(system_or_fallback(Some(utc.clone()), &mut warned), utc);
        assert!(!warned);
        assert_eq!(system_or_fallback(None, &mut warned), Zone::FALLBACK);
        assert!(warned);
        assert_eq!(system_or_fallback(None, &mut warned), Zone::FALLBACK);
        assert_eq!(date(Zone::FALLBACK.day(BEFORE_MIDNIGHT)), "2026-12-17");
    }

    #[test]
    fn import_is_idempotent_and_bounded() {
        let home = dir("import");
        let ledger = Ledger::open(
            Store::open(&home, None).unwrap(),
            Zone::fixed(8 * 3600),
            BEFORE_MIDNIGHT,
        );
        ledger.sample(BEFORE_MIDNIGHT, 0, 100, false);
        let rows = json!([{"date":"2026-12-17","proxy":1000},{"date":"2025-01-01","proxy":5}]);
        assert_eq!(ledger.import(&rows, BEFORE_MIDNIGHT), Ok(1));
        assert_eq!(ledger.import(&rows, BEFORE_MIDNIGHT), Ok(0));
        assert_eq!(ledger.today(BEFORE_MIDNIGHT, 0, 100).proxy, 1000);
        assert!(ledger
            .import(&json!([{"date":"12/17"}]), BEFORE_MIDNIGHT)
            .is_err());
        assert!(ledger
            .import(&json!([{"date":"2026-12-17","proxy":-1}]), BEFORE_MIDNIGHT)
            .is_err());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn an_import_that_cannot_be_written_fails() {
        // Android deletes its 今日代理 only after a successful import.
        let home = dir("import-unwritable");
        Store::open(&home, None)
            .unwrap()
            .write(FILE, br#"{"version":2,"days":{}}"#)
            .unwrap();
        let ledger = open_at(&home);
        let rows = json!([{"date":"2026-12-17","proxy":1000}]);
        assert!(ledger.import(&rows, BEFORE_MIDNIGHT).is_err());
        // Retried, it changes nothing in memory and still fails.
        assert!(ledger.import(&rows, BEFORE_MIDNIGHT).is_err());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn a_retried_import_succeeds_only_once_its_days_are_written() {
        // The first write fails (a directory in the file's place): the days
        // changed in memory, so the retry changes none, yet it fails until a
        // state holding them is on disk.
        let home = dir("import-retry");
        let ledger = open_at(&home);
        fs::create_dir(home.join(FILE)).unwrap();
        fs::write(home.join(FILE).join("x"), b"").unwrap();
        let rows = json!([{"date":"2026-12-17","proxy":1000}]);
        assert!(ledger.import(&rows, BEFORE_MIDNIGHT).is_err());
        assert!(ledger.import(&rows, BEFORE_MIDNIGHT).is_err());
        fs::remove_dir_all(home.join(FILE)).unwrap();
        assert_eq!(ledger.import(&rows, BEFORE_MIDNIGHT), Ok(0));
        assert_eq!(open_at(&home).today(BEFORE_MIDNIGHT, 0, 0).proxy, 1000);
        // Days outside the window, or empty ones, need no write.
        let other = dir("import-nothing");
        fs::create_dir(other.join(FILE)).unwrap();
        let ledger = open_at(&other);
        let nothing = json!([{"date":"2025-01-01","proxy":5},{"date":"2026-12-17","proxy":0}]);
        assert_eq!(ledger.import(&nothing, BEFORE_MIDNIGHT), Ok(0));
        fs::remove_dir_all(home).unwrap();
        fs::remove_dir_all(other).unwrap();
    }
}
