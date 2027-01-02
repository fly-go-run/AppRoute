//! PL2-M3 (docs/specs/PL2-control-plane-in-core.md): subscription and rule
//! sources, one implementation for every target. A host gives a directory
//! and, on Android, a key; the core keeps the cache, schedules refreshes,
//! isolates a bad source and reports each source's state. A URL never
//! reaches a file name, a log line or the state file.
//!
//! The router runs these passes from its own configuration
//! (src/router/sources.rs). Every other host hands its configuration, with
//! the subscription URLs in `sourceUrls`, to `Host` (host.rs).
mod host;
mod store;

pub use crate::store::Store;
pub use crate::subscription::Usage;
pub(crate) use host::{without_sources, Host};

use crate::{engine::State, rules::Remote};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// A subscription as its host lists it. `interval` is in seconds.
#[derive(Clone, Debug, Default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub interval: i64,
}

impl Subscription {
    /// Seconds between automatic refreshes. A negative interval (the apps
    /// write -1) is manual: never refreshed by the timer. 0 keeps the daily
    /// default of the Go daemon.
    pub fn refresh_interval(&self) -> Option<u64> {
        match self.interval {
            i if i < 0 => None,
            0 => Some(crate::defaults::LEGACY_SUBSCRIPTION_INTERVAL),
            i => Some(i as u64),
        }
    }
    /// The cache file: keyed by id and URL, so a changed address starts clean.
    pub fn file(&self) -> String {
        Store::subscription_file(&self.id, &self.url)
    }
}

/// An external rule set. Its definition comes from the cache or a download;
/// the core's rule refresh (src/rules/refresh.rs) keeps it current after.
#[derive(Clone, Debug)]
pub struct RuleSource {
    pub name: String,
    pub url: String,
    pub behavior: String,
    pub format: String,
}

#[derive(Clone, Copy, Debug)]
pub enum Pass<'a> {
    /// An explicit load (a start, a reload, a configuration change):
    /// downloads a source only when it has no usable cache and is not
    /// backing off.
    Load,
    /// The timer: also a source whose cache is older than its interval.
    Timer,
    /// A manual refresh of these subscriptions (all of them when empty):
    /// their backoff is reset and they are downloaded whatever their age.
    Refresh(&'a [String]),
    /// What is on disk, nothing else (an agent's change on the router, AG1):
    /// no download may hold it or its undo up.
    Cached,
}

/// Why a subscription did not update, kept until it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Failure {
    /// No answer: offline, a timeout, an HTTP or TLS error.
    Download,
    /// An answer without usable nodes (a login page, an empty or broken
    /// body), or a body the policy refused.
    Parse,
}

pub type Downloaded = Result<(String, Usage), ()>;
/// How a pass downloads. Production uses `Via`; tests serve bodies.
pub trait Fetch: Sync {
    fn fetch<'a>(&'a self, url: &'a str) -> Pin<Box<dyn Future<Output = Downloaded> + Send + 'a>>;
}

/// The core's own path: 节点选择's node first, then direct by the policy's
/// resolver. Before a core runs (a host's cold start), direct by the system
/// resolver.
pub(crate) struct Via<'a>(pub Option<&'a crate::policy::Policy>);
impl Fetch for Via<'_> {
    fn fetch<'a>(&'a self, url: &'a str) -> Pin<Box<dyn Future<Output = Downloaded> + Send + 'a>> {
        Box::pin(async move {
            #[cfg(test)]
            if let Some(served) = testing::served(url) {
                testing::VIA
                    .with_borrow_mut(|v| v.push(self.0.map(|p| p.groups.contains_key("节点选择"))));
                return served.map(|body| (body, Usage::default())).ok_or(());
            }
            let download = async {
                match self.0 {
                    Some(policy) => {
                        Box::pin(crate::subscription::download_source(url, policy)).await
                    }
                    None => Box::pin(crate::subscription::download_direct(url)).await,
                }
            };
            tokio::time::timeout(Duration::from_secs(12), download)
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or(())
        })
    }
}

/// A subscription: HTTPS, or plain HTTP (owner, 2026-12-18: a local or LAN
/// host without TLS is the user's choice), with a host, and nothing that
/// could move the secret elsewhere: no userinfo in the authority, no fragment
/// or backslash anywhere. An `@` in the path or query is an ordinary
/// character (Android's `document::subscribe` and the downloader accept it
/// there).
pub(crate) fn valid_subscription_url(s: &str) -> bool {
    valid_url(s, false)
}

/// An external rule set: the same, HTTPS only (`policy.rs`).
pub(crate) fn valid_rule_url(s: &str) -> bool {
    valid_url(s, true)
}

fn valid_url(s: &str, https_only: bool) -> bool {
    s.parse::<http::Uri>().is_ok_and(|u| {
        (u.scheme_str() == Some("https") || (!https_only && u.scheme_str() == Some("http")))
            && u.host().is_some()
            && !u.authority().is_some_and(|a| a.as_str().contains('@'))
            && !s.contains(['#', '\\'])
    }) && crate::subscription::address(s).is_ok()
}

/// All subscription bodies and rule definitions of one pass together, as
/// the Android loader bounded them before PL2-M3 (and `Policy` bounds the
/// configuration it compiles from).
const TOTAL: usize = 8 << 20;

/// Cache reads, decryption, node checks and writes: off the I/O thread, so a
/// large subscription or slow storage never stalls the connections on it.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| "source worker failed".into())
}

/// A failed download leaves the cache's mtime alone, so the source stays due.
/// Without this every 60 s tick would fetch it again for as long as it fails.
/// Memory only: a restart retries at once, which is what a restart is for.
/// Keyed by cache file (id and URL), so a changed address starts clean.
#[derive(Default)]
struct Backoff(Mutex<HashMap<String, (u32, Instant)>>);
impl Backoff {
    const FIRST: u64 = 300;
    const MAX: u64 = 6 * 3600;
    fn delay(failures: u32) -> Duration {
        let doublings = failures.saturating_sub(1).min(16);
        Duration::from_secs((Self::FIRST << doublings).min(Self::MAX))
    }
    fn until(&self, key: &str) -> Option<Instant> {
        self.0.lock().unwrap().get(key).map(|&(_, until)| until)
    }
    fn waiting(&self, key: &str, now: Instant) -> bool {
        self.until(key).is_some_and(|until| now < until)
    }
    fn failed(&self, key: &str, now: Instant) {
        let mut map = self.0.lock().unwrap();
        let entry = map.entry(key.to_owned()).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now + Self::delay(entry.0);
    }
    fn succeeded(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
    fn retain(&self, keep: &HashSet<String>) {
        self.0.lock().unwrap().retain(|file, _| keep.contains(file));
    }
    fn reset(&self) {
        self.0.lock().unwrap().clear();
    }
}

#[derive(Clone)]
struct Listed {
    id: String,
    name: String,
    interval: i64,
    file: String,
    available: bool,
    fetchable: bool,
}

#[derive(Default)]
struct Track {
    /// The subscriptions of the configuration in effect, in its order.
    listed: Vec<Listed>,
    /// By cache file: the last attempt's failure, until one succeeds.
    errors: HashMap<String, Failure>,
    /// By cache file, persisted in the state file.
    usage: BTreeMap<String, Usage>,
    /// False for a state file of another version or one that cannot be read
    /// (src/sources/store.rs `load_usage`): it is never replaced.
    usage_writable: bool,
    /// Cache files that exist but held no usable body when last read (a bad
    /// checksum, a wrong key, no valid node): due like a missing cache.
    unusable: HashSet<String>,
}

/// One host's sources: the cache, the backoff and what the `sources`
/// control operation reports.
pub struct Manager {
    store: Store,
    backoff: Backoff,
    track: Mutex<Track>,
    /// A host that keeps its own document (Android) confirms it before the
    /// files of the configuration it replaced are removed (`clean`): until
    /// then a rollback to that document still finds its cache. The router's
    /// configuration file is its document, so it cleans on every commit.
    deferred_cleanup: bool,
}

/// What a pass found, for the host to compile.
pub struct Gathered {
    /// Usable bodies by subscription id: the configuration's `sourceBodies`.
    pub bodies: Map<String, Value>,
    /// Rule definitions by set name: the configuration's `ruleBodies`.
    pub rules: Map<String, Value>,
    /// Subscriptions without a usable body: the configuration leaves them
    /// out, the rest start. The timer keeps trying them.
    pub left_out: Vec<String>,
    pub pending: Pending,
}

/// What to save once the policy compiled from a pass is in effect. Only
/// bodies that compiled together into a complete policy are cached.
pub struct Pending {
    subscriptions: Vec<(String, String, Usage)>,
    rules: Vec<(PathBuf, String)>,
    listed: Vec<Listed>,
    offline: bool,
}
impl Pending {
    /// A subscription downloaded a usable body in this pass.
    pub fn fresh(&self) -> bool {
        !self.subscriptions.is_empty()
    }
}

fn millis(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl Manager {
    pub(crate) fn subscription_node(&self, target: &str) -> Option<String> {
        let (name, id) = target.rsplit_once(" · ")?;
        let file = {
            let track = self.track.lock().ok()?;
            track
                .listed
                .iter()
                .find(|s| s.available && s.id == id)?
                .file
                .clone()
        };
        let body = self.store.read(&file)?;
        let body = std::str::from_utf8(&body).ok()?;
        let nodes = crate::import::source(body)
            .or_else(|| crate::document::source_nodes(body, false).ok().map(|p| p.0))?;
        let mut found = nodes.iter().filter(|node| node["name"] == name);
        let node = found.next()?;
        found.next().is_none().then(|| node.to_string())
    }

    pub fn new(store: Store) -> Self {
        let (usage, usage_writable) = store.load_usage();
        Self {
            store,
            backoff: Backoff::default(),
            track: Mutex::new(Track {
                usage,
                usage_writable,
                ..Default::default()
            }),
            deferred_cleanup: false,
        }
    }
    /// A manager whose host confirms each document it commits (`clean`).
    pub fn deferred(store: Store) -> Self {
        Self {
            deferred_cleanup: true,
            ..Self::new(store)
        }
    }
    pub fn store(&self) -> &Store {
        &self.store
    }
    pub fn reset_backoff(&self) {
        self.backoff.reset();
    }

    fn stale(&self, s: &Subscription) -> bool {
        if !valid_subscription_url(&s.url) {
            return false;
        }
        let file = s.file();
        // A modification time in the future (a clock set back, a reboot
        // before NTP) counts as just written, not as a missing cache. A cache
        // that held no usable body counts as missing, whatever its time.
        let age = self
            .store
            .modified(&file)
            .filter(|_| !self.track.lock().unwrap().unusable.contains(&file))
            .map(|t| t.elapsed().unwrap_or_default());
        // A missing cache needs a body even for a manual subscription.
        match (age, s.refresh_interval()) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(age), Some(every)) => age.as_secs() >= every,
        }
    }
    /// Whether the timer has a subscription to download.
    pub fn due(&self, subs: &[Subscription], now: Instant) -> bool {
        subs.iter()
            .any(|s| self.stale(s) && !self.backoff.waiting(&s.file(), now))
    }

    fn failed(&self, file: &str, why: Failure, now: Instant) {
        self.backoff.failed(file, now);
        self.track
            .lock()
            .unwrap()
            .errors
            .insert(file.to_owned(), why);
    }

    /// Reads, downloads and checks every source of one pass. A subscription
    /// without a usable body is left out, never the whole pass; with
    /// `offline` (the router's `-check`) nothing is downloaded and a missing
    /// body fails the pass. A rule set without a definition fails it too.
    pub async fn gather(
        &self,
        subs: &[Subscription],
        rules: &[RuleSource],
        pass: Pass<'_>,
        offline: bool,
        fetch: &dyn Fetch,
        now: Instant,
    ) -> Result<Gathered, String> {
        let mut ids = HashSet::new();
        for s in subs {
            if !crate::policy::valid_name(&s.id) || !ids.insert(&s.id) {
                return Err("invalid or duplicate subscription".into());
            }
        }
        let forced = |s: &Subscription| match pass {
            Pass::Refresh(ids) => ids.is_empty() || ids.contains(&s.id),
            _ => false,
        };
        for s in subs.iter().filter(|s| forced(s)) {
            self.backoff.succeeded(&s.file());
        }
        let mut bodies = Map::new();
        let mut left_out = Vec::new();
        let mut pending = Pending {
            subscriptions: Vec::new(),
            rules: Vec::new(),
            listed: Vec::new(),
            offline,
        };
        let store = self.store.clone();
        let files: Vec<String> = subs.iter().map(Subscription::file).collect();
        let cached = blocking(move || {
            files
                .into_iter()
                .map(|file| {
                    let body = store
                        .read(&file)
                        .and_then(|b| String::from_utf8(b).ok())
                        .filter(|b| crate::subscription::valid_nodes(b));
                    let unusable = body.is_none() && store.modified(&file).is_some();
                    (file, body, unusable)
                })
                .collect::<Vec<_>>()
        })
        .await?;
        {
            let mut track = self.track.lock().unwrap();
            for (file, _, unusable) in &cached {
                if *unusable {
                    track.unusable.insert(file.clone());
                } else {
                    track.unusable.remove(file);
                }
            }
        }
        // Bounded as it is gathered, before anything is cloned or composed.
        let mut total = 0usize;
        let mut count = |size: usize, pending: &Pending| {
            total = total.saturating_add(size);
            if total > TOTAL {
                // What this pass downloaded backs off, or every tick would
                // download it again.
                self.reject(pending, now);
                return Err("sources exceed 8 MiB".to_owned());
            }
            Ok(())
        };
        for (s, (file, old, _)) in subs.iter().zip(cached) {
            // A stored address the downloader cannot fetch (an older app
            // saved it): this subscription is unavailable, the others go on.
            let fetchable = valid_subscription_url(&s.url);
            if !fetchable {
                self.track
                    .lock()
                    .unwrap()
                    .errors
                    .insert(file.clone(), Failure::Download);
            }
            let old = old.filter(|_| fetchable);
            let waiting = self.backoff.waiting(&file, now);
            let download = fetchable
                && !offline
                && match pass {
                    Pass::Load => old.is_none() && !waiting,
                    Pass::Timer => (old.is_none() || self.stale(s)) && !waiting,
                    Pass::Refresh(_) => forced(s) || (old.is_none() && !waiting),
                    Pass::Cached => false,
                };
            let body = if download {
                match fetch.fetch(&s.url).await {
                    Ok((body, usage)) => {
                        let checked = blocking(move || {
                            crate::subscription::valid_nodes(&body).then_some(body)
                        })
                        .await?;
                        match checked {
                            Some(body) => {
                                pending
                                    .subscriptions
                                    .push((file.clone(), s.id.clone(), usage));
                                Some(body)
                            }
                            None => {
                                self.failed(&file, Failure::Parse, now);
                                old
                            }
                        }
                    }
                    Err(()) => {
                        self.failed(&file, Failure::Download, now);
                        old
                    }
                }
            } else {
                old
            };
            pending.listed.push(Listed {
                id: s.id.clone(),
                name: s.name.clone(),
                interval: s.interval,
                file,
                available: body.is_some(),
                fetchable,
            });
            match body {
                Some(body) => {
                    count(body.len(), &pending)?;
                    bodies.insert(s.id.clone(), Value::String(body));
                }
                None if offline => {
                    return Err("subscription cache missing for offline validation".into())
                }
                None => left_out.push(s.id.clone()),
            }
        }
        let mut sets = Map::new();
        for r in rules {
            if !valid_rule_url(&r.url) {
                return Err("external rule sets require HTTPS".into());
            }
            let path =
                Remote::cache_path(self.store.dir(), &r.name, &r.url, &r.behavior, &r.format);
            let file = path.clone();
            let cached = blocking(move || {
                crate::store::read_checked(&file).and_then(|b| {
                    let size = b.len();
                    serde_json::from_slice::<Value>(&b).ok().map(|v| (v, size))
                })
            })
            .await?;
            let (value, size) = match cached {
                Some(cached) => cached,
                None => {
                    if offline || matches!(pass, Pass::Cached) {
                        return Err("rule cache missing for offline validation".into());
                    }
                    let (body, _) = fetch
                        .fetch(&r.url)
                        .await
                        .map_err(|_| "HTTPS source download failed")?;
                    let size = body.len();
                    let (behavior, format) = (r.behavior.clone(), r.format.clone());
                    let (_, v) =
                        blocking(move || crate::management::parse_rules(&body, &behavior, &format))
                            .await?
                            .ok_or("invalid rule body")?;
                    pending.rules.push((path, r.name.clone()));
                    (v, size)
                }
            };
            count(size, &pending)?;
            sets.insert(r.name.clone(), value);
        }
        Ok(Gathered {
            bodies,
            rules: sets,
            left_out,
            pending,
        })
    }

    /// The policy compiled from a pass is in effect: save the new bodies and
    /// their usage and end their backoff. Then, unless the host confirms its
    /// document first (`deferred`), remove what no source of the
    /// configuration names any more (`clean`). `keep_rules` is the rule
    /// cache of the policy in effect; without it the rule cache is left
    /// alone. The file I/O runs on a blocking worker.
    pub async fn commit(
        &self,
        pending: Pending,
        mut bodies: Map<String, Value>,
        mut rules: Map<String, Value>,
        keep_rules: Option<HashSet<PathBuf>>,
    ) -> Result<(), String> {
        let writes: Vec<(String, String, Usage)> = pending
            .subscriptions
            .iter()
            .filter_map(|(file, id, usage)| match bodies.remove(id) {
                Some(Value::String(body)) => Some((file.clone(), body, *usage)),
                _ => None,
            })
            .collect();
        let rule_writes: Vec<(PathBuf, Value)> = pending
            .rules
            .iter()
            .filter_map(|(path, name)| Some((path.clone(), rules.remove(name)?)))
            .collect();
        drop((bodies, rules));
        let store = self.store.clone();
        let (saved, rules_saved) = blocking(move || {
            let saved: Vec<(String, Usage, bool)> = writes
                .into_iter()
                .map(|(file, body, usage)| {
                    let ok = store.write(&file, body.as_bytes()).is_ok();
                    (file, usage, ok)
                })
                .collect();
            let rules_saved = rule_writes.iter().fold(true, |ok, (path, def)| {
                Remote::save(path, def).is_ok() && ok
            });
            (saved, rules_saved)
        })
        .await?;
        let mut result = Ok(());
        if !rules_saved {
            result = Err("cannot save rule cache".into());
        }
        let usage = {
            let mut track = self.track.lock().unwrap();
            let mut usage_changed = false;
            for (file, usage, ok) in &saved {
                if !ok {
                    // The source stays due, so the timer downloads it again.
                    result = Err("cannot save subscription cache".into());
                    continue;
                }
                self.backoff.succeeded(file);
                track.errors.remove(file);
                track.unusable.remove(file);
                if *usage != Usage::default() && track.usage.get(file) != Some(usage) {
                    track.usage.insert(file.clone(), *usage);
                    usage_changed = true;
                }
            }
            track.listed = pending.listed;
            (usage_changed && track.usage_writable).then(|| track.usage.clone())
        };
        if let Some(usage) = usage {
            let store = self.store.clone();
            if blocking(move || store.save_usage(&usage)).await?.is_err() {
                result = Err("cannot save source state".into());
            }
        }
        // A check (offline) may read another configuration than the one
        // running: it never removes anything.
        if result.is_ok() && !pending.offline && !self.deferred_cleanup {
            let manager_store = self.store.clone();
            let plan = self.cleanup_plan();
            blocking(move || Self::remove(&manager_store, plan, keep_rules.as_ref()))
                .await?
                .and(result)
        } else {
            result
        }
    }

    /// What `clean` removes: every cache file and usage entry no subscription
    /// of the configuration in effect names. The usage left, to save.
    fn cleanup_plan(&self) -> (HashSet<String>, Option<BTreeMap<String, Usage>>) {
        let mut track = self.track.lock().unwrap();
        let keep: HashSet<String> = track.listed.iter().map(|l| l.file.clone()).collect();
        track.errors.retain(|file, _| keep.contains(file));
        track.unusable.retain(|file| keep.contains(file));
        self.backoff.retain(&keep);
        let before = track.usage.len();
        track.usage.retain(|file, _| keep.contains(file));
        let usage =
            (track.usage.len() != before && track.usage_writable).then(|| track.usage.clone());
        (keep, usage)
    }
    fn remove(
        store: &Store,
        (keep, usage): (HashSet<String>, Option<BTreeMap<String, Usage>>),
        keep_rules: Option<&HashSet<PathBuf>>,
    ) -> Result<(), String> {
        store.cleanup(&keep, keep_rules);
        match usage {
            Some(usage) if store.save_usage(&usage).is_err() => {
                Err("cannot save source state".into())
            }
            _ => Ok(()),
        }
    }

    /// The host committed the document of the configuration in effect:
    /// remove the cache files and usage of every source it no longer names.
    /// `keep_rules` as in `commit`. Blocking file I/O: never call it on an
    /// I/O worker.
    pub fn clean(&self, keep_rules: Option<&HashSet<PathBuf>>) -> Result<(), String> {
        Self::remove(&self.store, self.cleanup_plan(), keep_rules)
    }

    /// The host's document has no source left (no core runs on it): removes
    /// every subscription and rule cache file and the usage of this store.
    /// Nothing else in the directory (choices, traffic, Fake-IP journal).
    pub fn clear(store: Store) -> Result<(), String> {
        let manager = Self::new(store);
        manager.clean(Some(&HashSet::new()))
    }

    /// The quota an older host cache kept beside a body it imported
    /// (`Store::import`), unless this state has one for that body. On disk
    /// before it answers, so the host's older copy goes only once it is; a
    /// state that may not be written (another version) refuses it.
    pub(crate) fn import_usage(&self, entries: Vec<(String, Usage)>) -> Result<(), String> {
        let usage = {
            let mut track = self.track.lock().unwrap();
            let mut changed = false;
            for (file, usage) in entries {
                if usage != Usage::default() && !track.usage.contains_key(&file) {
                    track.usage.insert(file, usage);
                    changed = true;
                }
            }
            if !changed {
                return Ok(());
            }
            if !track.usage_writable {
                return Err("source state cannot be written".into());
            }
            track.usage.clone()
        };
        self.store
            .save_usage(&usage)
            .map_err(|_| "cannot save source state".into())
    }

    /// The policy refused what a pass downloaded: those sources back off.
    pub fn reject(&self, pending: &Pending, now: Instant) {
        for (file, _, _) in &pending.subscriptions {
            self.failed(file, Failure::Parse, now);
        }
    }

    /// Each subscription of the configuration in effect: when its body was
    /// saved, why its last update failed, whether the policy has its nodes,
    /// its quota, and when the timer will next download it (null: manual).
    pub fn status(&self, now: Instant) -> Value {
        let now_ms = millis(SystemTime::now());
        let track = self.track.lock().unwrap();
        let list: Vec<Value> = track
            .listed
            .iter()
            .map(|l| {
                let modified = self.store.modified(&l.file).map(millis);
                let interval = Subscription {
                    interval: l.interval,
                    ..Default::default()
                }
                .refresh_interval();
                // A cache without a usable body is due now, as a missing one.
                let cached = modified.filter(|_| !track.unusable.contains(&l.file));
                let mut next = match (cached, interval) {
                    (None, _) => Some(now_ms),
                    (Some(_), None) => None,
                    (Some(at), Some(every)) => Some(at.saturating_add(every.saturating_mul(1000))),
                };
                if let (Some(n), Some(until)) = (next.as_mut(), self.backoff.until(&l.file)) {
                    let wait = until.saturating_duration_since(now).as_millis() as u64;
                    *n = (*n).max(now_ms + wait);
                }
                json!({
                    "id": l.id,
                    "name": l.name,
                    "interval": interval.map_or(-1, |s| s as i64),
                    "updatedAt": modified.map(|t| t.min(now_ms)),
                    "available": l.available,
                    "error": track.errors.get(&l.file),
                    "usage": track.usage.get(&l.file),
                    "nextRefresh": next.filter(|_| l.fetchable),
                })
            })
            .collect();
        json!({ "subscriptions": list })
    }

    /// After a manual refresh: which of these subscriptions (all when
    /// empty) updated, and which kept their previous body or none. Only for
    /// a pass that downloaded every one of them and either applied what was
    /// new or had nothing new: then each one's error is this pass's. A pass
    /// that failed as a whole reports its own error instead.
    pub fn outcome(&self, ids: &[String], subs: &[Subscription]) -> Value {
        let track = self.track.lock().unwrap();
        let (mut refreshed, mut failed) = (Vec::new(), Vec::new());
        for s in subs
            .iter()
            .filter(|s| ids.is_empty() || ids.contains(&s.id))
        {
            if track.errors.contains_key(&s.file()) {
                failed.push(&s.id)
            } else {
                refreshed.push(&s.id)
            }
        }
        for id in ids.iter().filter(|id| !subs.iter().any(|s| &s.id == *id)) {
            failed.push(id);
        }
        json!({ "refreshed": refreshed, "failed": failed })
    }
}

/// How a core with sources answers `{"op":"sources"}` and
/// `{"op":"refreshSources"}`: the router reloads its configuration, every
/// other host goes through `Host`.
pub(crate) trait Driver: Send + Sync {
    fn manager(&self) -> &Manager;
    /// Downloads these subscriptions (all when empty) now, whatever their
    /// age and backoff, and applies what is new. Answers `outcome`.
    fn refresh(
        self: Arc<Self>,
        state: Arc<State>,
        ids: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>;
    /// A host whose applies resolve `sourceUrls` (not the router).
    fn host(&self) -> Option<&Host> {
        None
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::{cell::RefCell, collections::HashMap};

    /// Bodies by URL, and every URL asked for, while a test serves them.
    pub(crate) type Served = (HashMap<String, String>, Vec<String>);
    thread_local! {
        pub(crate) static SERVED: RefCell<Option<Served>> = const { RefCell::new(None) };
        /// For each served download: the policy it went through (whether
        /// that policy has 节点选择, the proxy-first path), none before a core.
        pub(crate) static VIA: RefCell<Vec<Option<bool>>> = const { RefCell::new(Vec::new()) };
    }
    pub(crate) fn served(url: &str) -> Option<Option<String>> {
        SERVED.with_borrow_mut(|s| {
            s.as_mut().map(|(bodies, asked)| {
                asked.push(url.to_owned());
                bodies.get(url).cloned()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn sub(id: &str, interval: i64) -> Subscription {
        Subscription {
            id: id.into(),
            name: id.into(),
            url: format!("https://example.com/{id}"),
            interval,
        }
    }
    fn manager(name: &str) -> (Manager, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rabbo-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        (Manager::new(Store::open(&dir, None).unwrap()), dir)
    }
    fn touch(m: &Manager, s: &Subscription, at: SystemTime) {
        fs::File::create(m.store.path(&s.file()))
            .unwrap()
            .set_modified(at)
            .unwrap();
    }

    #[test]
    fn invalid_address_has_no_timer_or_next_refresh() {
        let (m, dir) = manager("invalid-no-timer");
        let mut bad = sub("old", 60);
        bad.url.push_str("#broken");
        let subs = [bad];
        let now = Instant::now();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let g = rt
            .block_on(m.gather(&subs, &[], Pass::Load, false, &Via(None), now))
            .unwrap();
        rt.block_on(m.commit(g.pending, g.bodies, g.rules, None))
            .unwrap();
        assert!(!m.due(&subs, now + Duration::from_secs(3600)));
        let status = m.status(now);
        assert_eq!(status["subscriptions"][0]["error"], "download");
        assert!(status["subscriptions"][0]["nextRefresh"].is_null());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn removing_sources_also_forgets_failure_state() {
        let (m, dir) = manager("forget-failed");
        let file = sub("removed", 60).file();
        let now = Instant::now();
        m.failed(&file, Failure::Download, now);
        m.track.lock().unwrap().unusable.insert(file.clone());
        assert!(m.backoff.waiting(&file, now));
        m.clean(None).unwrap();
        let track = m.track.lock().unwrap();
        assert!(!track.errors.contains_key(&file));
        assert!(!track.unusable.contains(&file));
        assert!(!m.backoff.waiting(&file, now));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn negative_interval_is_manual_and_never_due() {
        let (m, dir) = manager("manual");
        let now = Instant::now();
        let (manual, daily, hourly) = (sub("manual", -1), sub("daily", 0), sub("hourly", 3600));
        assert_eq!(manual.refresh_interval(), None);
        assert_eq!(sub("other", -7).refresh_interval(), None);
        assert_eq!(daily.refresh_interval(), Some(86400));
        assert_eq!(hourly.refresh_interval(), Some(3600));
        // A missing cache needs a body, manual or not.
        assert!(m.due(std::slice::from_ref(&manual), now));
        for s in [&manual, &daily, &hourly] {
            touch(&m, s, UNIX_EPOCH + Duration::from_secs(1));
        }
        assert!(!m.due(std::slice::from_ref(&manual), now));
        assert!(m.due(std::slice::from_ref(&daily), now));
        assert!(m.due(std::slice::from_ref(&hourly), now));
        touch(&m, &hourly, SystemTime::now());
        assert!(!m.due(std::slice::from_ref(&hourly), now));
        assert!(m.due(&[manual, daily], now));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn future_cache_time_is_fresh_not_missing() {
        let (m, dir) = manager("future");
        let now = Instant::now();
        let ahead = SystemTime::now() + Duration::from_secs(7 * 86400);
        for s in [sub("manual", -1), sub("hourly", 3600)] {
            touch(&m, &s, ahead);
            assert!(!m.due(std::slice::from_ref(&s), now), "{}", s.id);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn failed_downloads_back_off_doubling_to_six_hours_and_reset() {
        let (m, dir) = manager("backoff");
        let s = sub("main", 3600);
        let subs = std::slice::from_ref(&s);
        let file = s.file();
        let backoff = &m.backoff;
        let t0 = Instant::now();
        assert!(m.due(subs, t0));
        let mut at = t0;
        for expected in [300, 600, 1200, 2400, 4800, 9600, 19200, 21600, 21600] {
            backoff.failed(&file, at);
            assert!(!m.due(subs, at));
            assert!(backoff.waiting(&file, at + Duration::from_secs(expected - 1)));
            at += Duration::from_secs(expected);
            assert!(!backoff.waiting(&file, at), "delay {expected}");
            assert!(m.due(subs, at));
        }
        for _ in 0..100 {
            backoff.failed(&file, at);
        }
        assert!(!backoff.waiting(&file, at + Duration::from_secs(21600)));
        backoff.succeeded(&file);
        assert!(m.due(subs, at));
        backoff.failed(&file, at);
        assert!(backoff.waiting(&file, at + Duration::from_secs(299)));
        assert!(!backoff.waiting(&file, at + Duration::from_secs(300)));
        backoff.failed(&file, at);
        backoff.reset();
        assert!(m.due(subs, at));
        fs::remove_dir_all(&dir).unwrap();
    }

    const GOOD: &str = "socks5://198.51.100.4:1080#a\n";

    // A failing source is left out of every pass and backs off; the others
    // load. A manual refresh resets its backoff and downloads it at once.
    #[test]
    fn a_bad_source_is_isolated_and_a_manual_refresh_retries_it() {
        let (m, dir) = manager("isolate");
        let (good, bad) = (sub("good", 3600), sub("bad", 3600));
        let subs = [good.clone(), bad.clone()];
        let served = HashMap::from([
            (good.url.clone(), GOOD.to_owned()),
            (bad.url.clone(), "<html>login</html>".to_owned()),
        ]);
        testing::SERVED.set(Some((served, Vec::new())));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let now = Instant::now();
        let gather = |pass| rt.block_on(m.gather(&subs, &[], pass, false, &Via(None), now));
        let g = gather(Pass::Load).unwrap();
        assert_eq!(g.left_out, ["bad"]);
        assert_eq!(g.bodies.keys().collect::<Vec<_>>(), ["good"]);
        rt.block_on(m.commit(g.pending, g.bodies, g.rules, None))
            .unwrap();
        let status = m.status(now);
        assert_eq!(status["subscriptions"][0]["error"], Value::Null);
        assert_eq!(status["subscriptions"][1]["error"], "parse");
        assert_eq!(status["subscriptions"][1]["available"], false);
        assert!(m.backoff.waiting(&bad.file(), now));
        // The explicit pass does not retry it while it backs off.
        let g = gather(Pass::Load).unwrap();
        assert!(!g.pending.fresh() && g.left_out == ["bad"]);
        let asked =
            || testing::SERVED.with_borrow_mut(|s| std::mem::take(&mut s.as_mut().unwrap().1));
        assert_eq!(asked(), [good.url.clone(), bad.url.clone()]);
        let refresh = [bad.id.clone()];
        let g = gather(Pass::Refresh(&refresh)).unwrap();
        assert_eq!(asked(), std::slice::from_ref(&bad.url));
        assert_eq!(m.outcome(&refresh, &subs)["failed"], json!(["bad"]));
        assert!(!g.pending.fresh());
        testing::SERVED.set(None);
        fs::remove_dir_all(&dir).unwrap();
    }

    // An address an older app saved but the downloader cannot fetch (a
    // fragment, userinfo, a port out of range) makes that subscription
    // unavailable; it is never asked for and the others load.
    #[test]
    fn a_stored_address_the_core_cannot_fetch_is_isolated() {
        let (m, dir) = manager("unfetchable");
        let good = sub("good", 3600);
        let subs: Vec<_> = [
            "https://example.com/s#frag",
            "https://user@example.com/s",
            "http://nas.local:99999/s",
        ]
        .iter()
        .enumerate()
        .map(|(i, url)| Subscription {
            url: (*url).into(),
            ..sub(&format!("bad{i}"), 3600)
        })
        .chain([good.clone()])
        .collect();
        testing::SERVED.set(Some((
            HashMap::from([(good.url.clone(), GOOD.to_owned())]),
            Vec::new(),
        )));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let now = Instant::now();
        let g = rt
            .block_on(m.gather(&subs, &[], Pass::Refresh(&[]), false, &Via(None), now))
            .unwrap();
        assert_eq!(g.left_out, ["bad0", "bad1", "bad2"]);
        assert_eq!(g.bodies.keys().collect::<Vec<_>>(), ["good"]);
        let asked = testing::SERVED.with_borrow_mut(|s| std::mem::take(&mut s.as_mut().unwrap().1));
        assert_eq!(asked, std::slice::from_ref(&good.url));
        rt.block_on(m.commit(g.pending, g.bodies, g.rules, None))
            .unwrap();
        let status = m.status(now);
        for i in 0..3 {
            assert_eq!(status["subscriptions"][i]["error"], "download");
            assert_eq!(status["subscriptions"][i]["available"], false);
        }
        testing::SERVED.set(None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn at_signs_are_refused_only_as_userinfo() {
        for ok in [
            "https://example.com/sub?email=me@example.org",
            "https://example.com/a@b/sub",
            "https://example.com:8443/sub?token=x",
            "http://192.168.1.2:8080/sub?token=x",
            "HTTP://nas.local/sub",
        ] {
            assert!(valid_subscription_url(ok), "{ok}");
        }
        for bad in [
            "https://user@example.com/sub",
            "https://user:pass@example.com/sub",
            "http://user@example.com/sub",
            "https://example.com/sub#frag",
            "https://example.com/a\\b",
            "ftp://example.com/sub",
            "https:///sub",
            "http:///sub",
        ] {
            assert!(!valid_subscription_url(bad), "{bad}");
        }
        // Rule sets stay HTTPS.
        assert!(valid_rule_url("https://example.com/set.txt"));
        assert!(!valid_rule_url("http://example.com/set.txt"));
        assert!(!valid_rule_url("https://user@example.com/set.txt"));
    }

    // All bodies of one pass stay within 8 MiB together, as the Android
    // loader bounded them; what the pass downloaded backs off.
    #[test]
    fn a_pass_beyond_eight_mib_in_total_fails_and_backs_off() {
        let (m, dir) = manager("total");
        // One node and a 3 MiB comment.
        let big = format!("{GOOD}# {}\n", "x".repeat(3 << 20));
        let subs: Vec<Subscription> = (0..3).map(|i| sub(&format!("s{i}"), 3600)).collect();
        let served = subs.iter().map(|s| (s.url.clone(), big.clone())).collect();
        testing::SERVED.set(Some((served, Vec::new())));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let now = Instant::now();
        let gathered = rt.block_on(m.gather(&subs, &[], Pass::Load, false, &Via(None), now));
        assert_eq!(gathered.err().as_deref(), Some("sources exceed 8 MiB"));
        assert!(m.backoff.waiting(&subs[0].file(), now));
        assert!(m.backoff.waiting(&subs[1].file(), now));
        // Two of them fit.
        let g = rt
            .block_on(m.gather(&subs[..2], &[], Pass::Refresh(&[]), false, &Via(None), now))
            .unwrap();
        assert_eq!(g.bodies.len(), 2);
        testing::SERVED.set(None);
        fs::remove_dir_all(&dir).unwrap();
    }

    // Cache reads and writes leave the I/O thread: a task on the same
    // current-thread runtime runs while a pass reads only cached bodies and
    // while it commits.
    #[test]
    fn cache_io_yields_the_io_thread() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (m, dir) = manager("blocking");
        let subs: Vec<Subscription> = (0..4).map(|i| sub(&format!("c{i}"), 3600)).collect();
        for s in &subs {
            m.store.write(&s.file(), GOOD.as_bytes()).unwrap();
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ticks = Arc::new(AtomicUsize::new(0));
        let counter = ticks.clone();
        rt.spawn(async move {
            loop {
                counter.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });
        let now = Instant::now();
        let g = rt
            .block_on(m.gather(&subs, &[], Pass::Load, false, &Via(None), now))
            .unwrap();
        assert_eq!(g.bodies.len(), 4);
        assert!(
            ticks.swap(0, Ordering::Relaxed) > 0,
            "reading the cache yields"
        );
        let served = HashMap::from([(subs[0].url.clone(), GOOD.to_owned())]);
        testing::SERVED.set(Some((served, Vec::new())));
        let refresh = [subs[0].id.clone()];
        let g = rt
            .block_on(m.gather(&subs, &[], Pass::Refresh(&refresh), false, &Via(None), now))
            .unwrap();
        testing::SERVED.set(None);
        ticks.store(0, Ordering::Relaxed);
        rt.block_on(async {
            // Nothing before the commit yields.
            m.commit(g.pending, g.bodies, g.rules, None).await.unwrap();
        });
        assert!(
            ticks.load(Ordering::Relaxed) > 0,
            "writing the cache yields"
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
