//! Sources for every host but the router (Android now; macOS and iOS next).
//! The host's configuration names each subscription's URL in `sourceUrls`
//! (by id) and each external rule set's in `ruleSources`; the core fills in
//! `sourceBodies` and `ruleBodies` from its cache or a download, leaves out
//! a subscription without a usable body, and refreshes in the background
//! while the core runs. A configuration without `sourceUrls` carries its
//! own bodies and passes through unchanged.
use super::{Driver, Gathered, Manager, Pass, RuleSource, Store, Subscription, Via};
use crate::{engine::State, policy::Policy, Core};
use serde_json::{json, Value};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(crate) struct Host {
    manager: Manager,
    start_cancelled: tokio::sync::watch::Sender<bool>,
    cache_only: tokio::sync::watch::Sender<bool>,
    applied: tokio::sync::Mutex<Applied>,
    // Serialize explicit refreshes without making an apply wait for the network.
    refreshes: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Applied {
    /// The host configuration in effect: URLs, never bodies.
    config: Option<Zeroizing<String>>,
    /// Bumped by every publish, so a background pass never replaces a
    /// policy published while it downloaded.
    generation: u64,
}

/// A cold start's result, for `attach` once a core runs on its policy.
pub(crate) struct Prepared {
    config: Zeroizing<String>,
    gathered: Option<Gathered>,
}

/// A host configuration taken apart: what to gather, and the rest.
struct Plan {
    subs: Vec<Subscription>,
    rules: Vec<RuleSource>,
    root: Value,
}

fn plan(json: &str) -> Result<Option<Plan>, String> {
    let mut root: Value = serde_json::from_str(json).map_err(|_| "invalid configuration")?;
    let Some(urls) = root.as_object_mut().and_then(|o| o.remove("sourceUrls")) else {
        return Ok(None);
    };
    let urls = urls.as_object().ok_or("invalid sourceUrls")?;
    let profile = &root["appProfile"];
    let mut subs = Vec::new();
    for item in profile["subscriptions"].as_array().into_iter().flatten() {
        let id = item["id"].as_str().ok_or("missing source id")?;
        let url = urls
            .get(id)
            .and_then(Value::as_str)
            .ok_or("missing subscription URL")?;
        subs.push(Subscription {
            id: id.to_owned(),
            name: item["name"].as_str().unwrap_or(id).to_owned(),
            url: url.trim().to_owned(),
            interval: item["interval"].as_i64().unwrap_or(0),
        });
    }
    let mut rules = Vec::new();
    for item in profile["ruleSets"].as_array().into_iter().flatten() {
        let name = item["name"].as_str().ok_or("invalid set name")?;
        let external = item["url"]
            .as_str()
            .is_some_and(|u| u.starts_with("secret:"));
        if !external || root["ruleBodies"].get(name).is_some() {
            continue;
        }
        let source = &root["ruleSources"][name];
        let (Some(url), Some(format)) = (source[0].as_str(), source[1].as_str()) else {
            return Err("missing rule source".into());
        };
        rules.push(RuleSource {
            name: name.to_owned(),
            url: url.trim().to_owned(),
            behavior: item["behavior"]
                .as_str()
                .ok_or("missing rule behavior")?
                .to_owned(),
            format: format.to_owned(),
        });
    }
    Ok(Some(Plan { subs, rules, root }))
}

impl Plan {
    /// The configuration the policy compiles from: the gathered bodies in,
    /// a subscription without one out of the profile.
    fn compose(&self, g: &Gathered) -> Result<String, String> {
        let mut root = self.root.clone();
        let o = root.as_object_mut().ok_or("invalid configuration")?;
        let bodies = o
            .entry("sourceBodies")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("sourceBodies must be an object")?;
        bodies.extend(g.bodies.iter().map(|(k, v)| (k.clone(), v.clone())));
        let rules = o
            .entry("ruleBodies")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("invalid rule bodies")?;
        for (name, def) in &g.rules {
            rules.insert(name.clone(), Value::String(def.to_string()));
        }
        if let Some(list) = o
            .get_mut("appProfile")
            .and_then(|p| p.get_mut("subscriptions"))
            .and_then(Value::as_array_mut)
        {
            list.retain(|s| !g.left_out.iter().any(|id| s["id"] == id.as_str()));
        }
        o.insert("allowPartialSources".into(), json!(true));
        Ok(root.to_string())
    }
}

/// The part of a host configuration that stands without its sources'
/// bodies, for `ar_core_check_sources`: every subscription `sourceUrls`
/// names is left out, and each external rule set from `ruleSources` is one
/// entry that matches nothing (the core refuses an empty set). A
/// configuration without `sourceUrls` is itself. Hosts check a change with
/// it before they act on it (iOS: before replacing the tailnet node), and
/// tell a start that failed for want of any node (macOS: no nodes here).
pub(crate) fn without_sources(json: &str) -> Result<String, String> {
    let Some(plan) = plan(json)? else {
        return Ok(json.to_owned());
    };
    let rules = plan
        .rules
        .iter()
        .map(|r| (r.name.clone(), nothing(&r.behavior)))
        .collect();
    let g = Gathered {
        bodies: serde_json::Map::new(),
        rules,
        left_out: plan.subs.iter().map(|s| s.id.clone()).collect(),
        pending: super::Pending {
            subscriptions: Vec::new(),
            rules: Vec::new(),
            listed: Vec::new(),
            offline: true,
        },
    };
    plan.compose(&g)
}

/// A rule set of that behavior that matches nothing (the core refuses an
/// empty one).
fn nothing(behavior: &str) -> Value {
    let entry = match behavior {
        "domain" => "rabbo.invalid",
        "ipcidr" => "192.0.2.255/32",
        _ => "DOMAIN,rabbo.invalid",
    };
    json!({"behavior": behavior, "payload": [entry]})
}

/// A subscription left out must not leave the core without any node.
fn usable(p: &Policy, g: &Gathered) -> Result<(), String> {
    if !g.left_out.is_empty() && p.nodes.is_empty() {
        return Err("no usable subscription or cache".into());
    }
    Ok(())
}

type Adjust<'a> = &'a dyn Fn(&mut Policy) -> Result<(), String>;

/// What the host added after compiling (its tailnet bridge), carried into a
/// policy the core compiles itself from the stored configuration. The DNS
/// servers and split zones the host sent since (`{"op":"network"}`,
/// `setSplitDNSZones`) are newer than that configuration's: the new policy
/// takes the live ones as it is published, so one that arrives while the
/// pass downloads is kept too.
fn carry(current: &Policy) -> impl Fn(&mut Policy) -> Result<(), String> {
    #[cfg(unix)]
    let (tailnet, magic) = (current.tailnet, current.dns.magic_dns);
    #[cfg(not(unix))]
    let _ = current;
    move |p: &mut Policy| {
        let dns = std::sync::Arc::get_mut(&mut p.dns).ok_or("shared DNS during setup")?;
        dns.follow_live_network();
        #[cfg(unix)]
        {
            p.tailnet = tailnet;
            if magic.is_some() {
                dns.magic_dns = magic;
            }
        }
        Ok(())
    }
}

impl Manager {
    // Speculative downloads must not publish errors or backoff from an obsolete pass.
    // Never copy usage, bodies or the list of active subscriptions.
    fn attempt(&self) -> Self {
        let track = self.track.lock().unwrap();
        Self {
            store: self.store.clone(),
            track: std::sync::Mutex::new(super::Track {
                errors: track.errors.clone(),
                unusable: track.unusable.clone(),
                ..Default::default()
            }),
            backoff: super::Backoff(std::sync::Mutex::new(
                self.backoff.0.lock().unwrap().clone(),
            )),
            deferred_cleanup: true,
        }
    }

    fn accept_attempt(&self, attempt: Self, subs: &[Subscription]) {
        let mut change = attempt.track.into_inner().unwrap();
        let mut deadlines = attempt.backoff.0.into_inner().unwrap();
        let mut track = self.track.lock().unwrap();
        let mut backoff = self.backoff.0.lock().unwrap();
        for file in subs.iter().map(Subscription::file) {
            if let Some(error) = change.errors.remove(&file) {
                track.errors.insert(file.clone(), error);
            }
            if change.unusable.contains(&file) {
                track.unusable.insert(file.clone());
            } else {
                track.unusable.remove(&file);
            }
            if let Some(until) = deadlines.remove(&file) {
                backoff.insert(file, until);
            } else {
                backoff.remove(&file);
            }
        }
    }
}

impl Host {
    pub fn new(store: Store) -> Self {
        Self {
            manager: Manager::deferred(store),
            start_cancelled: tokio::sync::watch::channel(false).0,
            cache_only: tokio::sync::watch::channel(false).0,
            applied: Default::default(),
            refreshes: Default::default(),
        }
    }
    pub fn store(&self) -> &Store {
        self.manager.store()
    }

    /// `ar_sources_import`: the bodies this cache cannot use are written
    /// (`Store::import`), and the quota that came with them goes into the
    /// source state. Answers how many entries were written.
    pub fn import(&self, json: &str) -> Result<usize, String> {
        let (written, usage) = self.store().import(json)?;
        self.manager.import_usage(usage)?;
        Ok(written)
    }

    // Unlike stop_inspections this does not poison a core retained by the UI.
    pub(crate) fn cache_only(&self, enabled: bool) {
        self.cache_only.send_replace(enabled);
    }

    pub(crate) fn cancel_start(&self) {
        self.start_cancelled.send_replace(true);
    }

    /// A cold start, before any core runs: downloads go direct. The caller
    /// starts a core on the policy, then calls `attach`.
    pub fn prepare(&self, json: &str, adjust: Adjust) -> Result<(Policy, Prepared), String> {
        let mut cancelled = self.start_cancelled.subscribe();
        if *cancelled.borrow() {
            return Err("start cancelled".into());
        }
        let config = Zeroizing::new(json.to_owned());
        // Renames remembered in the store are followed before groups and
        // chains are built (PL2-M1).
        let platform = crate::platform::Platform::current();
        let cold = |json: &str| Policy::compile_cold(json, self.store(), platform);
        let Some(plan) = plan(json)? else {
            let mut policy = cold(json)?;
            adjust(&mut policy)?;
            return Ok((
                policy,
                Prepared {
                    config,
                    gathered: None,
                },
            ));
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "runtime unavailable")?;
        let now = Instant::now();
        let gathered = rt.block_on(async {
            tokio::select! {
                biased;
                _ = cancelled.wait_for(|v| *v) => Err("start cancelled".into()),
                g = self.manager.gather(&plan.subs, &plan.rules, Pass::Load, false, &Via(None), now) => g,
            }
        });
        rt.shutdown_background();
        let g = gathered?;
        let compiled = plan.compose(&g).and_then(|resolved| {
            let mut policy = cold(&resolved)?;
            adjust(&mut policy)?;
            usable(&policy, &g)?;
            Ok(policy)
        });
        match compiled {
            Ok(policy) => Ok((
                policy,
                Prepared {
                    config,
                    gathered: Some(g),
                },
            )),
            Err(e) => {
                self.manager.reject(&g.pending, now);
                Err(e)
            }
        }
    }

    /// The core started on the prepared policy: save what it downloaded,
    /// keep its rule sets fresh in the same directory, answer the control
    /// operations and refresh in the background.
    pub fn attach(self: Arc<Self>, core: &Core, prepared: Prepared) -> Result<(), String> {
        let state = &core.state;
        state
            .sources
            .set(self.clone())
            .map_err(|_| "sources already attached")?;
        if let Some(g) = prepared.gathered {
            core.worker().block_on(self.commit(state, g));
        }
        // The same store keeps the manual selections (PL2-M1), sealed with
        // the same key on Android.
        if state.selections.get().is_none() {
            core.attach_selections(self.store().clone())?;
        }
        core.attach_rules(self.store().dir());
        if let Ok(mut applied) = self.applied.try_lock() {
            applied.config = Some(prepared.config);
            applied.generation += 1;
        }
        core.worker().spawn(self.clone().run(Arc::downgrade(state)));
        Ok(())
    }

    /// A cache failure never undoes the policy in effect: the source stays
    /// due and the timer downloads it again. Nothing is removed until the
    /// host confirms its document (`clean`).
    async fn commit(&self, state: &State, g: Gathered) {
        let keep = state
            .policy
            .read()
            .ok()
            .map(|p| p.rule_cache_files(self.store().dir()));
        let _ = self
            .manager
            .commit(g.pending, g.bodies, g.rules, keep)
            .await;
    }

    /// Publishes a pass's policy; the caller then commits the pass. What
    /// the policy refuses backs off.
    fn publish(
        &self,
        state: &Arc<State>,
        compiled: Result<Policy, String>,
        adjust: Adjust,
        g: &Gathered,
    ) -> Result<(), String> {
        let result = compiled.and_then(|mut p| {
            adjust(&mut p)?;
            usable(&p, g)?;
            state.publish(p, &tokio::runtime::Handle::current())
        });
        if result.is_err() {
            self.manager.reject(&g.pending, Instant::now());
        }
        result
    }

    /// The host committed the document of the configuration in effect:
    /// the cache of every source it no longer names goes (`Manager::clean`).
    /// Until then a rollback to the previous document finds its cache.
    pub fn clean(&self, core: &Core) -> Result<(), String> {
        core.worker().block_on(async {
            let _applied = self.applied.lock().await;
            let keep = core
                .state
                .policy
                .read()
                .map_err(|_| "lock unavailable")?
                .rule_cache_files(self.store().dir());
            self.manager.clean(Some(&keep))
        })
    }

    /// The host applies a new configuration to the core this host is
    /// attached to. A subscription it adds is downloaded here; a host
    /// stopping the core (`ar_core_stop_inspections`) does not wait for it.
    pub fn apply(&self, core: &Core, json: &str, adjust: Adjust) -> Result<(), String> {
        core.inspect(async {
            let mut applied = self.applied.lock().await;
            let Some(plan) = plan(json)? else {
                let mut p = core.compile_update(json)?;
                adjust(&mut p)?;
                core.apply_policy(p)?;
                self.manager.track.lock().unwrap().listed.clear();
                applied.config = None;
                applied.generation += 1;
                return Ok(());
            };
            let previous = core
                .state
                .policy
                .read()
                .map_err(|_| "lock unavailable")?
                .clone();
            // The host's DNS servers and split zones are as of when it built
            // this configuration; what it reports while the pass downloads
            // is newer and wins.
            let mark = previous.dns.network_mark();
            let mut cancel = self.cache_only.subscribe();
            let offline = *cancel.borrow_and_update();
            let via = Via(Some(&previous));
            let attempt = self.manager.attempt();
            let g = tokio::select! {
                biased;
                _ = cancel.wait_for(|value| *value), if !offline => return Err("source apply cancelled".into()),
                result = attempt.gather(&plan.subs, &plan.rules, Pass::Load, offline, &via, Instant::now()) => result?,
            };
            let compiled = plan
                .compose(&g)
                .and_then(|resolved| Policy::compile_update(&resolved, Some(&previous)))
                .and_then(|mut p| {
                    std::sync::Arc::get_mut(&mut p.dns)
                        .ok_or("shared DNS during setup")?
                        .follow_network_since(mark);
                    Ok(p)
                });
            self.publish(&core.state, compiled, adjust, &g)?;
            self.manager.accept_attempt(attempt, &plan.subs);
            self.commit(&core.state, g).await;
            applied.config = Some(Zeroizing::new(json.to_owned()));
            applied.generation += 1;
            Ok(())
        })
        .unwrap_or_else(|| Err("core stopping".into()))
    }

    /// The policy `json` would give, from the caches alone: nothing is
    /// downloaded, saved or published (src/candidate.rs). Answers the names
    /// of the subscriptions and rule sets that have no cache yet: the first
    /// are left out, the second match nothing.
    pub(crate) async fn candidate(
        &self,
        json: &str,
        previous: &Arc<Policy>,
    ) -> Result<(Policy, Vec<String>), String> {
        let Some(mut plan) = plan(json)? else {
            return Ok((Policy::compile_update(json, Some(previous))?, Vec::new()));
        };
        let store = self.store();
        let (subs, absent): (Vec<_>, Vec<_>) = plan.subs.into_iter().partition(|s| {
            store
                .read(&s.file())
                .and_then(|b| String::from_utf8(b).ok())
                .is_some_and(|b| crate::subscription::valid_nodes(&b))
        });
        let (rules, bare): (Vec<_>, Vec<_>) = plan.rules.into_iter().partition(|r| {
            let path = crate::rules::Remote::cache_path(
                store.dir(),
                &r.name,
                &r.url,
                &r.behavior,
                &r.format,
            );
            crate::store::read_checked(&path).is_some()
        });
        plan.subs = subs;
        plan.rules = rules;
        let mut g = self
            .manager
            .attempt()
            .gather(
                &plan.subs,
                &plan.rules,
                Pass::Load,
                true,
                &Via(Some(previous)),
                Instant::now(),
            )
            .await?;
        g.left_out.extend(absent.iter().map(|s| s.id.clone()));
        for r in &bare {
            g.rules.insert(r.name.clone(), nothing(&r.behavior));
        }
        let policy = compile(&plan, &g, previous).await?;
        usable(&policy, &g)?;
        let missing = absent.into_iter().map(|s| s.name);
        Ok((
            policy,
            missing.chain(bare.into_iter().map(|r| r.name)).collect(),
        ))
    }

    async fn run(self: Arc<Self>, state: Weak<State>) {
        // Let a start settle (DNS, the first probes) before downloading.
        tokio::time::sleep(Duration::from_secs(10)).await;
        loop {
            let Some(strong) = state.upgrade() else { break };
            self.tick(&strong).await;
            drop(strong);
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    /// One timer pass. Downloads outside the lock; publishes only if nothing
    /// else did meanwhile, or the next tick looks again.
    async fn tick(&self, state: &Arc<State>) {
        let Ok(_refresh) = self.refreshes.try_lock() else {
            return;
        };
        if !*state.network.borrow() {
            return;
        }
        let (config, generation) = {
            let applied = self.applied.lock().await;
            match &applied.config {
                Some(c) => (c.clone(), applied.generation),
                None => return,
            }
        };
        let Ok(Some(plan)) = plan(&config) else {
            return;
        };
        let now = Instant::now();
        if !self.manager.due(&plan.subs, now) {
            return;
        }
        let Ok(previous) = state.policy.read().map(|p| p.clone()) else {
            return;
        };
        let attempt = self.manager.attempt();
        let result = attempt
            .gather(
                &plan.subs,
                &plan.rules,
                Pass::Timer,
                false,
                &Via(Some(&previous)),
                now,
            )
            .await;
        let compiled = match &result {
            Ok(g) if g.pending.fresh() => Some(compile(&plan, g, &previous).await),
            _ => None,
        };
        let mut applied = self.applied.lock().await;
        if applied.generation != generation {
            return;
        }
        self.manager.accept_attempt(attempt, &plan.subs);
        let (Ok(g), Some(compiled)) = (result, compiled) else {
            return;
        };
        if self.publish(state, compiled, &carry(&previous), &g).is_ok() {
            applied.generation += 1;
            self.commit(state, g).await;
            drop(applied);
            drop(_refresh);
            published(state);
        }
    }
}

/// Tells the host's event hook that a refresh put a policy into effect.
fn published(state: &State) {
    let Ok(policy) = state.policy.read().map(|p| p.clone()) else {
        return;
    };
    state.book.published(&policy.missing_targets);
}

/// Off the I/O thread: a large subscription takes a while to compile.
async fn compile(plan: &Plan, g: &Gathered, previous: &Arc<Policy>) -> Result<Policy, String> {
    let resolved = plan.compose(g)?;
    let previous = previous.clone();
    tokio::task::spawn_blocking(move || Policy::compile_update(&resolved, Some(&previous)))
        .await
        .map_err(|_| "policy compiler failed")?
}

impl Driver for Host {
    fn manager(&self) -> &Manager {
        &self.manager
    }
    fn host(&self) -> Option<&Host> {
        Some(self)
    }
    fn refresh(
        self: Arc<Self>,
        state: Arc<State>,
        ids: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send>> {
        Box::pin(async move {
            let _refresh = self.refreshes.lock().await;
            let (config, generation) = {
                let applied = self.applied.lock().await;
                (
                    applied.config.clone().ok_or("no sources")?,
                    applied.generation,
                )
            };
            let plan = plan(&config)?.ok_or("no sources")?;
            let previous = state.policy.read().map_err(|_| "lock unavailable")?.clone();
            let via = Via(Some(&previous));
            let attempt = self.manager.attempt();
            let result = attempt
                .gather(
                    &plan.subs,
                    &plan.rules,
                    Pass::Refresh(&ids),
                    false,
                    &via,
                    Instant::now(),
                )
                .await;
            // Nothing new: each requested source failed, and says why. A new
            // body the policy refuses fails the refresh as a whole.
            let compiled = match &result {
                Ok(g) if g.pending.fresh() => Some(compile(&plan, g, &previous).await),
                _ => None,
            };
            let mut applied = self.applied.lock().await;
            if applied.generation != generation {
                return Err("source refresh superseded".into());
            }
            self.manager.accept_attempt(attempt, &plan.subs);
            let g = result?;
            let changed = compiled.is_some();
            if let Some(compiled) = compiled {
                self.publish(&state, compiled, &carry(&previous), &g)?;
                applied.generation += 1;
                self.commit(&state, g).await;
            }
            let outcome = self.manager.outcome(&ids, &plan.subs);
            drop(applied);
            drop(_refresh);
            if changed {
                published(&state);
            }
            Ok(outcome)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::testing::SERVED;
    use std::collections::HashMap;

    // A source refresh compiles the stored configuration, whose DNS servers
    // are those of the start: the servers the host sent since stay.
    #[test]
    fn a_refresh_keeps_the_dns_servers_the_host_sent_since() {
        let dir = std::env::temp_dir().join(format!("rabbo-host-dns-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let url = "https://example.com/s";
        let config = json!({
            "version": 1,
            "rules": "MATCH,节点选择",
            "appProfile": {"version": 1, "subscriptions": [{"id": "s", "name": "S", "interval": 3600}]},
            "sourceUrls": {"s": url},
            "allowPartialSources": true,
            "dns": {"upstream": "192.0.2.53:53"},
        })
        .to_string();
        let serve = |body: &str| {
            SERVED.set(Some((
                HashMap::from([(url.to_owned(), body.to_owned())]),
                Vec::new(),
            )));
        };
        serve("socks5://198.51.100.4:1080#first\n");
        let host = Arc::new(Host::new(Store::open(&dir, None).unwrap()));
        let (policy, prepared) = host.prepare(&config, &|_| Ok(())).unwrap();
        let core = Core::start_policy(policy, None).unwrap();
        host.clone().attach(&core, prepared).unwrap();
        let live = || core.state.resolver().unwrap().upstreams();
        let first: std::net::SocketAddr = "192.0.2.53:53".parse().unwrap();
        assert_eq!(live(), (Some(first), vec![]));

        let sent: Vec<std::net::SocketAddr> = vec![
            "192.0.2.54:53".parse().unwrap(),
            "192.0.2.55:53".parse().unwrap(),
        ];
        core.control(r#"{"op":"network","upstreams":["192.0.2.54:53","192.0.2.55:53"]}"#)
            .unwrap();
        serve("socks5://198.51.100.5:1080#second\n");
        let answer = core
            .control(r#"{"op":"refreshSources","ids":["s"]}"#)
            .unwrap();
        assert!(answer.contains(r#""refreshed":["s"]"#), "{answer}");
        assert!(core
            .state
            .policy
            .read()
            .unwrap()
            .nodes
            .contains_key("second · s"));
        assert_eq!(
            live(),
            (Some(sent[0]), vec![sent[1]]),
            "the host's servers stay"
        );

        // A host apply carries its own servers.
        core.control(r#"{"op":"network","upstream":null}"#).unwrap();
        host.apply(&core, &config, &|_| Ok(())).unwrap();
        assert_eq!(live(), (Some(first), vec![]));
        SERVED.set(None);
        drop(core);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod apple_tests {
    use super::*;
    use crate::sources::testing::SERVED;
    use std::{collections::HashMap, sync::Mutex};

    static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    extern "C" fn hook(_: u64, event: *const std::ffi::c_char) {
        let text = unsafe { std::ffi::CStr::from_ptr(event) }.to_string_lossy();
        EVENTS.lock().unwrap().push(text.into_owned());
    }

    // A configuration naming its sources checks offline as far as it stands
    // without their bodies: its manual nodes count, a rule set of each kind
    // stands in as one that matches nothing, and a broken part still fails.
    #[test]
    fn a_configuration_with_sources_checks_without_their_bodies() {
        let check = |links: &str, rules: &str| {
            let config = json!({
                "version": 1,
                "shareLinks": links,
                "rules": rules,
                "appProfile": {"version": 1,
                    "subscriptions": [{"id": "s", "name": "S"}],
                    "ruleSets": [
                        {"name": "d", "url": "secret:rd", "behavior": "domain", "format": "text"},
                        {"name": "i", "url": "secret:ri", "behavior": "ipcidr", "format": "text"},
                        {"name": "c", "url": "secret:rc", "behavior": "classical", "format": "yaml"}]},
                "sourceUrls": {"s": "https://example.com/s"},
                "ruleSources": {"d": ["HTTPS://example.com/d", "text"], "i": ["https://example.com/i", "text"],
                    "c": ["https://example.com/c", "yaml"]},
                "allowPartialSources": true,
            })
            .to_string();
            // As `ar_core_check_sources` does.
            without_sources(&config)
                .and_then(|json| Policy::compile(&json))
                .map_or(-1, |p| p.nodes.len() as i32)
        };
        let rules = "RULE-SET,d,DIRECT\nRULE-SET,i,DIRECT\nRULE-SET,c,DIRECT\nMATCH,REJECT";
        assert_eq!(check("socks5://127.0.0.1:1#manual", rules), 1);
        assert_eq!(check("", rules), 0, "only the subscription had nodes");
        assert_eq!(check("", "RULE-SET,missing,DIRECT\nMATCH,REJECT"), -1);
    }

    #[test]
    fn cancelling_cold_start_interrupts_a_silent_server() {
        let dir = std::env::temp_dir().join(format!("ar-start-cancel-{}", std::process::id()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/s", listener.local_addr().unwrap());
        let host = Host::new(Store::open(&dir, None).unwrap());
        let config = json!({"version":1,"rules":"MATCH,REJECT","sourceUrls":{"s":url},
            "appProfile":{"version":1,"subscriptions":[{"id":"s"}]}})
        .to_string();
        let start = Instant::now();
        std::thread::scope(|scope| {
            let cold = scope.spawn(|| host.prepare(&config, &|_| Ok(())).err());
            let _peer = loop {
                if let Ok((p, _)) = listener.accept() {
                    break p;
                }
                assert!(start.elapsed() < Duration::from_secs(4));
                std::thread::sleep(Duration::from_millis(10));
            };
            host.cancel_start();
            assert_eq!(cold.join().unwrap().as_deref(), Some("start cancelled"));
        });
        assert_eq!(
            host.prepare(&config, &|_| Ok(())).err().as_deref(),
            Some("start cancelled")
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn applying_while_refresh_downloads_discards_the_late_result() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("ar-refresh-{}", std::process::id()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/s", listener.local_addr().unwrap());
        let host = Arc::new(Host::new(Store::open(&dir, None).unwrap()));
        let old = "socks5://198.51.100.4:1080#old\n";
        let legacy = json!({"subscriptions":[{"id":"s","url":url,"body":old}]});
        assert_eq!(host.import(&legacy.to_string()), Ok(1));
        let config = json!({"version":1,"rules":"MATCH,REJECT","sourceUrls":{"s":url},
            "appProfile":{"version":1,"subscriptions":[{"id":"s","interval":i64::MAX}]}})
        .to_string();
        let (policy, prepared) = host.prepare(&config, &|_| Ok(())).unwrap();
        let core = Core::start_policy(policy, None).unwrap();
        host.clone().attach(&core, prepared).unwrap();
        let status = host.manager.status(Instant::now());
        assert_eq!(status["subscriptions"][0]["nextRefresh"], u64::MAX);
        std::thread::scope(|scope| {
            let refreshing = scope.spawn(|| core.control(r#"{"op":"refreshSources","ids":["s"]}"#));
            let start = Instant::now();
            let mut peer = loop {
                if let Ok((p, _)) = listener.accept() {
                    break p;
                }
                assert!(start.elapsed() < Duration::from_secs(4));
                std::thread::sleep(Duration::from_millis(10));
            };
            core.apply(r#"{"version":1,"rules":"MATCH,REJECT"}"#)
                .unwrap();
            assert!(start.elapsed() < Duration::from_secs(5));
            let body = "socks5://198.51.100.5:1080#new\n";
            write!(
                peer,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
            assert_eq!(
                refreshing.join().unwrap(),
                Err("source refresh superseded".to_owned())
            );
        });
        assert!(core.state.policy.read().unwrap().nodes.is_empty());
        assert_eq!(
            host.manager.status(Instant::now())["subscriptions"],
            json!([])
        );
        assert_eq!(
            host.store()
                .read(&Store::subscription_file("s", &url))
                .unwrap(),
            old.as_bytes()
        );
        host.clean(&core).unwrap();
        assert!(host
            .store()
            .read(&Store::subscription_file("s", &url))
            .is_none());
        drop(core);
        std::fs::remove_dir_all(dir).unwrap();
    }

    // A host stopping the core does not wait for the downloads of an apply
    // (a refresh takes the same path, `Core::inspect`): it gives up and
    // fails, and so does every later one.
    #[test]
    fn stopping_the_core_cancels_its_source_downloads() {
        let dir = std::env::temp_dir().join(format!("rabbo-host-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Accepts and never answers: each download would wait for its timeout.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/s", silent.local_addr().unwrap().port());
        let host = Arc::new(Host::new(Store::open(&dir, None).unwrap()));
        let plain = json!({"version": 1, "rules": "MATCH,REJECT"}).to_string();
        let (policy, prepared) = host.prepare(&plain, &|_| Ok(())).unwrap();
        let core = Core::start_policy(policy, None).unwrap();
        host.clone().attach(&core, prepared).unwrap();
        let config = json!({
            "version": 1,
            "rules": "MATCH,REJECT",
            "appProfile": {"version": 1, "subscriptions": [{"id": "s", "name": "S"}]},
            "sourceUrls": {"s": url},
            "allowPartialSources": true,
        })
        .to_string();
        let started = Instant::now();
        std::thread::scope(|scope| {
            let apply = scope.spawn(|| host.apply(&core, &config, &|_| Ok(())));
            std::thread::sleep(std::time::Duration::from_millis(300));
            core.stop_inspections();
            assert_eq!(apply.join().unwrap(), Err("core stopping".into()));
        });
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(
            host.apply(&core, &config, &|_| Ok(())),
            Err("core stopping".into())
        );
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The Mac's older cache comes with its quota: imported with the body,
    // reported by `sources`, never over one the store has. A refresh then
    // tells the event hook which app-policy targets name nothing now.
    #[test]
    fn an_import_keeps_the_quota_and_a_refresh_is_announced() {
        let dir = std::env::temp_dir().join(format!("rabbo-host-apple-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let url = "https://example.com/a";
        let host = Arc::new(Host::new(Store::open(&dir, None).unwrap()));
        let usage = json!({"used": 5, "total": 10});
        let request = json!({"subscriptions": [{"id": "a", "url": url,
            "body": "socks5://198.51.100.4:1080#old\n", "updatedAt": 1_000_000_000_000u64, "usage": usage}]})
        .to_string();
        assert_eq!(host.import(&request), Ok(1));
        assert_eq!(
            host.import(&request),
            Ok(0),
            "importing again changes nothing"
        );
        // A try that wrote the body but not its quota: the next one brings
        // the quota for that same body; a newer body never takes an older one.
        let b = "socks5://198.51.100.4:1080#b\n";
        let entry = |body: &str, usage: Value| {
            json!({"subscriptions": [{"id": "b", "url": url, "body": body, "usage": usage}]})
                .to_string()
        };
        assert_eq!(host.import(&entry(b, Value::Null)), Ok(1));
        assert_eq!(host.import(&entry(b, json!({"used": 7}))), Ok(0));
        let quota = |host: &Host| {
            let file = Store::subscription_file("b", url);
            host.manager
                .track
                .lock()
                .unwrap()
                .usage
                .get(&file)
                .map(|u| u.used)
        };
        assert_eq!(quota(&host), Some(Some(7)));
        let fresh = Host::new(Store::open(&dir, None).unwrap());
        assert_eq!(quota(&fresh), Some(Some(7)), "the quota was written");
        let newer = "socks5://198.51.100.4:1080#newer\n";
        let c = Store::subscription_file("c", url);
        fresh.store().write(&c, newer.as_bytes()).unwrap();
        let older = json!({"subscriptions": [{"id": "c", "url": url, "body": "socks5://198.51.100.4:1080#older\n", "usage": {"used": 1}}]});
        assert_eq!(fresh.import(&older.to_string()), Ok(0));
        assert!(!fresh.manager.track.lock().unwrap().usage.contains_key(&c));

        // A fresh store reads the quota from disk.
        let host = Arc::new(Host::new(Store::open(&dir, None).unwrap()));

        let config = json!({
            "version": 1,
            "rules": "MATCH,节点选择",
            "appProfile": {"version": 1, "subscriptions": [{"id": "a", "name": "A", "interval": 86400}]},
            "sourceUrls": {"a": url},
            "allowPartialSources": true,
        })
        .to_string();
        SERVED.set(Some((HashMap::new(), Vec::new())));
        let (policy, prepared) = host.prepare(&config, &|_| Ok(())).unwrap();
        let core = Core::start_policy(policy, None).unwrap();
        host.clone().attach(&core, prepared).unwrap();
        let status: Value =
            serde_json::from_str(&core.control(r#"{"op":"sources"}"#).unwrap()).unwrap();
        let sub = &status["subscriptions"][0];
        assert_eq!(
            sub["usage"],
            json!({"used": 5, "total": 10, "expire": null})
        );
        assert_eq!(sub["updatedAt"], 1_000_000_000_000u64);
        assert!(
            SERVED.with_borrow(|s| s.as_ref().unwrap().1.is_empty()),
            "the cache served the start"
        );

        *core.state.book.hook.lock().unwrap() = Some((7, hook));
        SERVED.set(Some((
            HashMap::from([(
                url.to_owned(),
                "socks5://198.51.100.5:1080#new\n".to_owned(),
            )]),
            Vec::new(),
        )));
        let answer = core
            .control(r#"{"op":"refreshSources","ids":["a"]}"#)
            .unwrap();
        assert!(answer.contains(r#""refreshed":["a"]"#), "{answer}");
        let events = EVENTS.lock().unwrap().clone();
        assert!(
            events
                .iter()
                .any(|e| e.contains(r#""kind":"missing-targets""#)),
            "{events:?}"
        );
        SERVED.set(None);
        drop(core);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
