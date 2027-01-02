//! The daemon's configuration on the shared sources (src/sources/, PL2-M3).
//! Online inputs are fetched through the policy in effect (节点选择's node
//! first, then direct), as on every target; a start, before any policy is
//! in effect, uses the explicit, marked bootstrap resolver. Only cache
//! documents that compiled together into a complete policy.
use super::{
    config::{Config, Loaded, Subscription},
    managed,
};
use crate::{
    engine::State,
    policy::Policy,
    rules::Remote,
    sources::{self, Manager, Pass, RuleSource, Store, Via},
};
use serde_json::{json, Value};
use std::{future::Future, pin::Pin, sync::Arc, time::Instant};

/// A timer or manual pass that downloaded no new usable body: each source's
/// failure is in its state, and nothing is applied.
const NOTHING_NEW: &str = "no new subscription body";

impl Subscription {
    fn id(&self) -> &str {
        if self.id.trim().is_empty() {
            self.name.trim()
        } else {
            self.id.trim()
        }
    }
    fn source(&self) -> sources::Subscription {
        sources::Subscription {
            id: self.id().to_owned(),
            name: self.name.clone(),
            url: self.url.trim().to_owned(),
            interval: self.interval,
        }
    }
    pub(super) fn refresh_interval(&self) -> Option<u64> {
        self.source().refresh_interval()
    }
}

impl Config {
    pub(super) fn manager(&self) -> Arc<Manager> {
        self.sources.clone().unwrap_or_else(|| {
            let store = Store::open(self.home(), None).expect("a store without a key");
            Arc::new(Manager::new(store))
        })
    }
    pub(super) fn source_list(&self) -> Vec<sources::Subscription> {
        self.subscriptions
            .iter()
            .flatten()
            .map(Subscription::source)
            .collect()
    }

    pub fn needs_fetch(&self) -> Result<bool, String> {
        let home = self.home();
        let mut ids = std::collections::HashSet::new();
        let mut missing = false;
        for s in self.subscriptions.iter().flatten() {
            if !crate::policy::valid_name(s.id())
                || !ids.insert(s.id())
                || !sources::valid_subscription_url(s.url.trim())
            {
                return Err("invalid or duplicate subscription".into());
            }
            missing |= !home.join(s.source().file()).is_file();
        }
        let profile = self.written_profile()?;
        for def in profile["ruleSets"].as_array().into_iter().flatten() {
            let url = def["url"].as_str().ok_or("missing rule URL")?;
            if crate::rules::snapshot(url).is_some() {
                continue;
            }
            let name = def["name"].as_str().ok_or("missing rule name")?;
            let kind = def["behavior"].as_str().ok_or("missing rule behavior")?;
            let format = def["format"].as_str().unwrap_or("text");
            if !sources::valid_rule_url(url)
                || !matches!(kind, "domain" | "ipcidr" | "classical")
                || !matches!(format, "yaml" | "list" | "text" | "mrs" | "")
            {
                return Err("unsupported external rule source".into());
            }
            missing |= !Remote::cache_path(&home, name, url, kind, format).is_file();
        }
        Ok(missing)
    }
    pub fn due(&self) -> bool {
        self.manager().due(&self.source_list(), Instant::now())
    }
    /// `Pass::Timer` is the timer's refresh of due subscriptions and
    /// `Pass::Refresh` a manual one. Every other load (start, SIGHUP,
    /// POST /reload, a mode switch) is explicit and clears the backoff, so
    /// it retries a failed source at once. A subscription without a usable
    /// body is left out and the rest load; it stays listed, so the timer
    /// keeps it due.
    /// `previous`: the policy in effect, which the new one follows renamed
    /// nodes from; none on a start.
    pub async fn prepare(
        self,
        pass: Pass<'_>,
        offline: bool,
        previous: Option<Arc<Policy>>,
    ) -> Result<Loaded, String> {
        let (loaded, cache) = self.stage(pass, offline, previous).await?;
        cache.commit().await?;
        Ok(loaded)
    }

    pub(super) async fn stage(
        mut self,
        pass: Pass<'_>,
        offline: bool,
        previous: Option<Arc<Policy>>,
    ) -> Result<(Loaded, CacheCommit), String> {
        let manager = self.manager();
        if matches!(pass, Pass::Load) {
            manager.reset_backoff();
        }
        self.needs_fetch()?;
        // Only a start has no policy in effect.
        let bootstrap = match &previous {
            Some(_) => None,
            None => Some(self.policy(&json!({"version":1,"rules":"MATCH,DIRECT","dns":{"upstreams":self.dns.direct_servers}}).to_string())?),
        };
        let via = Via(previous.as_deref().or(bootstrap.as_ref()));
        let profile = self.written_profile()?;
        let mut rules = Vec::new();
        for def in profile["ruleSets"].as_array().into_iter().flatten() {
            let url = def["url"].as_str().ok_or("missing rule URL")?;
            if crate::rules::snapshot(url).is_some() {
                continue;
            }
            rules.push(RuleSource {
                name: def["name"].as_str().ok_or("missing rule name")?.to_owned(),
                url: url.to_owned(),
                behavior: def["behavior"]
                    .as_str()
                    .ok_or("missing rule behavior")?
                    .to_owned(),
                format: def["format"].as_str().unwrap_or("text").to_owned(),
            });
        }
        let now = Instant::now();
        let gathered = manager
            .gather(&self.source_list(), &rules, pass, offline, &via, now)
            .await?;
        if !matches!(pass, Pass::Load | Pass::Cached) && !gathered.pending.fresh() {
            return Err(NOTHING_NEW.into());
        }
        let sources::Gathered {
            bodies,
            rules: sets,
            left_out,
            pending,
        } = gathered;
        self.bodies = bodies;
        self.external = sets;
        // The policy cannot name a source without a body. The running
        // configuration still lists it, so the timer keeps it due.
        let all = self.subscriptions.clone();
        if let Some(list) = self.subscriptions.as_mut() {
            list.retain(|s| !left_out.iter().any(|id| id == s.id()));
        }
        let mode = self.mode.clone();
        let compiled = tokio::task::spawn_blocking(move || match previous {
            Some(running) => self.compile_after(&mode, Some(&running)),
            None => {
                let start = managed::start(self, |cfg| cfg.compile_after(&mode, None));
                start.map(|(loaded, fault)| Loaded { fault, ..loaded })
            }
        })
        .await
        .map_err(|_| "policy compiler failed".to_owned())
        .and_then(|r| r);
        let mut loaded = match compiled {
            Ok(loaded) => loaded,
            // A body the policy rejects would otherwise be downloaded every tick.
            Err(e) => {
                manager.reject(&pending, now);
                return Err(e);
            }
        };
        loaded.cfg.subscriptions = all;
        let keep = loaded.policy.rule_cache_files(manager.store().dir());
        let bodies = std::mem::take(&mut loaded.cfg.bodies);
        let external = std::mem::take(&mut loaded.cfg.external);
        Ok((
            loaded,
            CacheCommit {
                manager,
                pending,
                bodies,
                external,
                keep,
            },
        ))
    }
}

// A rejected reload drops this value without touching the last working cache.
pub(super) struct CacheCommit {
    manager: Arc<Manager>,
    pending: sources::Pending,
    bodies: serde_json::Map<String, Value>,
    external: serde_json::Map<String, Value>,
    keep: std::collections::HashSet<std::path::PathBuf>,
}

impl CacheCommit {
    pub(super) async fn commit(self) -> Result<(), String> {
        self.manager
            .commit(self.pending, self.bodies, self.external, Some(self.keep))
            .await
    }
}

/// `{"op":"refreshSources"}` and POST /sources/refresh on the router: a
/// reload that downloads the named subscriptions first.
pub(super) struct Driver(pub Arc<Manager>);
impl sources::Driver for Driver {
    fn manager(&self) -> &Manager {
        &self.0
    }
    fn refresh(
        self: Arc<Self>,
        state: Arc<State>,
        ids: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send>> {
        Box::pin(async move {
            let g = super::gateway::of(&state).ok_or("gateway unavailable")?;
            // Nothing new: each requested source failed in this pass and says
            // why. Any other failure (the configuration, a rule set, the
            // policy, the cache) applied nothing and is the answer.
            match g.reload_with(&state, None, Pass::Refresh(&ids)).await {
                Ok(()) => {}
                Err(e) if e == NOTHING_NEW => {}
                Err(e) => return Err(e),
            }
            let subs = g.cfg.read().unwrap().source_list();
            Ok(self.0.outcome(&ids, &subs))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::testing::SERVED;
    use sha2::{Digest, Sha256};
    use std::{collections::HashMap, fs, time::Duration};

    fn sub(id: &str, interval: i64) -> Subscription {
        Subscription {
            id: id.into(),
            name: id.into(),
            url: format!("https://example.com/{id}"),
            interval,
        }
    }

    #[test]
    fn manual_stays_manual_in_the_profile() {
        let mut cfg = Config::default();
        cfg.subscriptions = Some(vec![sub("manual", -1), sub("daily", 0)]);
        assert_eq!(sub("manual", -1).refresh_interval(), None);
        // The profile keeps manual as the apps write it.
        let intervals: Vec<_> = cfg.profile().unwrap()["subscriptions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["interval"].clone())
            .collect();
        assert_eq!(intervals, [json!(-1), json!(86400)]);
    }

    // A timer refresh skips a cacheless source while it backs off and leaves
    // it out when its download fails, so the other subscriptions refresh. An
    // explicit load (PL2-M3) also starts without it.
    #[test]
    fn a_failing_cacheless_source_backs_off_and_does_not_block_others() {
        let base = std::env::temp_dir().join(format!("rabbo-blocked-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let yaml = base.join("rabbod.yaml");
        let fixture = include_str!("../../tests/fixtures/rr1.yaml");
        fs::write(&yaml, format!("{fixture}\nhome_dir: {}\n", base.display())).unwrap();
        let mut cfg = Config::read(&yaml, None).unwrap();
        let (broken, main) = (sub("broken", 3600), sub("main", 3600));
        cfg.subscriptions = Some(vec![broken.clone(), main.clone()]);
        let home = cfg.home();
        fs::create_dir_all(&home).unwrap();
        let old = "socks5://198.51.100.4:1080#old\n";
        let mut bytes = Sha256::digest(old.as_bytes()).to_vec();
        bytes.extend_from_slice(old.as_bytes());
        let main_file = home.join(main.source().file());
        fs::write(&main_file, bytes).unwrap();
        fs::File::options()
            .write(true)
            .open(&main_file)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(7200))
            .unwrap();
        // A cache no source names any more is removed by a successful load.
        let orphan = home.join(sub("gone", 3600).source().file());
        fs::write(&orphan, b"x").unwrap();
        let bodies = HashMap::from([(main.url.clone(), "socks5://198.51.100.5:1080#new\n".into())]);
        SERVED.set(Some((bodies, Vec::new())));
        let asked = || SERVED.with_borrow_mut(|s| std::mem::take(&mut s.as_mut().unwrap().1));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // A rejected reload must leave both the old body and the orphan untouched.
        let before = fs::read(&main_file).unwrap();
        let staged = rt
            .block_on(cfg.clone().stage(Pass::Timer, false, None))
            .unwrap();
        drop(staged);
        assert!(orphan.exists());
        assert_eq!(fs::read(&main_file).unwrap(), before);
        asked();
        cfg.manager().reset_backoff();
        // First tick: both downloads tried; the broken one is left out.
        let loaded = rt
            .block_on(cfg.clone().prepare(Pass::Timer, false, None))
            .unwrap();
        assert_eq!(asked(), [broken.url.clone(), main.url.clone()]);
        assert!(loaded.policy.nodes.contains_key("new · main"));
        assert!(!loaded.policy.nodes.keys().any(|n| n.ends_with(" · broken")));
        // Still listed, so it is retried once its backoff ends.
        assert_eq!(loaded.cfg.subscriptions.as_ref().unwrap().len(), 2);
        assert!(!orphan.exists());
        let status = cfg.manager().status(Instant::now());
        assert_eq!(status["subscriptions"][0]["error"], "download");
        assert_eq!(status["subscriptions"][0]["available"], false);
        assert_eq!(status["subscriptions"][1]["error"], Value::Null);

        // Next tick: nothing due, the broken source still backs off.
        assert!(!cfg.due());
        assert!(rt
            .block_on(cfg.clone().prepare(Pass::Timer, false, None))
            .is_err());
        assert!(asked().is_empty());

        // An explicit load resets the backoff, retries the broken source and
        // starts without it.
        let loaded = rt
            .block_on(cfg.clone().prepare(Pass::Load, false, None))
            .unwrap();
        assert_eq!(asked(), std::slice::from_ref(&broken.url));
        assert!(loaded.policy.nodes.contains_key("new · main"));

        // A manual refresh downloads a fresh source at once.
        let ids = [main.id.clone()];
        assert!(!cfg.due());
        rt.block_on(cfg.clone().prepare(Pass::Refresh(&ids), false, None))
            .unwrap();
        assert_eq!(asked(), std::slice::from_ref(&main.url));
        SERVED.set(None);
        fs::remove_dir_all(&base).unwrap();
    }

    // A manual refresh downloads through the policy in effect (节点选择's node
    // first), not the start's bootstrap resolver, and answers with what it
    // applied: a failed download is that source's failure, and a reload that
    // applied nothing for another reason is an error, never a stale success.
    #[test]
    fn a_manual_refresh_uses_the_running_policy_and_reports_what_it_applied() {
        use crate::sources::{testing::VIA, Driver as _};
        let base = std::env::temp_dir().join(format!("rabbo-refresh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let yaml = base.join("rabbod.yaml");
        let port = 20000 + std::process::id() % 20000;
        let fixture = include_str!("../../tests/fixtures/rr1.yaml")
            .replace("127.0.0.1:11053", &format!("127.0.0.1:{port}"));
        let main = sub("main", 3600);
        let text = format!(
            "{fixture}\nhome_dir: {}\nsubscriptions:\n  - {{id: main, name: main, url: \"{}\", interval: 3600}}\n",
            base.display(),
            main.url
        );
        fs::write(&yaml, &text).unwrap();
        let cfg = Config::read(&yaml, None).unwrap();
        let serve = |body: Option<&str>| {
            let bodies = body
                .map(|b| HashMap::from([(main.url.clone(), b.to_owned())]))
                .unwrap_or_default();
            SERVED.set(Some((bodies, Vec::new())));
            VIA.take();
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // A start has no policy in effect: the bootstrap resolver.
        serve(Some("socks5://198.51.100.5:1080#first\n"));
        let loaded = rt
            .block_on(cfg.clone().prepare(Pass::Load, false, None))
            .unwrap();
        assert_eq!(VIA.take(), [Some(false)]);
        let core = crate::Core::start_policy(loaded.policy, None).unwrap();
        let running = core.state.policy.read().unwrap().clone();
        let gateway = super::super::gateway::Gateway::new(
            yaml.clone(),
            loaded.cfg,
            Default::default(),
            &running,
        )
        .unwrap();
        drop(running);
        assert!(core.state.gateway.set(Box::new(gateway)).is_ok());
        let driver = Arc::new(Driver(cfg.manager()));
        let refresh = || {
            core.worker().block_on(
                driver
                    .clone()
                    .refresh(core.state.clone(), vec!["main".into()]),
            )
        };

        serve(Some("socks5://198.51.100.6:1080#second\n"));
        let answer = refresh().unwrap();
        assert_eq!(answer, json!({"refreshed":["main"],"failed":[]}));
        assert_eq!(VIA.take(), [Some(true)], "through the running policy");
        assert!(core
            .state
            .policy
            .read()
            .unwrap()
            .nodes
            .contains_key("second · main"));

        // The configuration cannot be read: nothing applied, an error.
        fs::write(&yaml, "inbound: [").unwrap();
        serve(Some("socks5://198.51.100.7:1080#third\n"));
        assert!(refresh().is_err());
        assert!(core
            .state
            .policy
            .read()
            .unwrap()
            .nodes
            .contains_key("second · main"));
        fs::write(&yaml, &text).unwrap();

        // The download fails: that source failed, the policy stays.
        serve(None);
        let answer = refresh().unwrap();
        assert_eq!(answer, json!({"refreshed":[],"failed":["main"]}));
        assert!(core
            .state
            .policy
            .read()
            .unwrap()
            .nodes
            .contains_key("second · main"));
        SERVED.set(None);
        drop(core);
        fs::remove_dir_all(&base).unwrap();
    }
}
