// Apple hosts explicitly attach a private cache directory. Standalone
// configurations never grant access to disk or start background downloads.
use super::{Definition, Remote, Set};
use crate::{control::now, policy::Policy, Core};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc},
    time::{Duration, UNIX_EPOCH},
};

impl Remote {
    fn cache(&self, home: &Path, name: &str) -> PathBuf {
        Self::cache_path(home, name, &self.url, &self.behavior, &self.format)
    }
    pub(crate) fn cache_path(
        home: &Path,
        name: &str,
        url: &str,
        behavior: &str,
        format: &str,
    ) -> PathBuf {
        let key = format!("{name}\0{url}\0{behavior}\0{format}");
        home.join("rust-rule-cache")
            .join(format!("{:x}", Sha256::digest(key.as_bytes())))
    }
    pub(crate) fn save(file: &Path, def: &impl serde::Serialize) -> std::io::Result<()> {
        let parent = file.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
        crate::desktop::create_dir(parent)?;
        let mut bytes = vec![0; 32];
        serde_json::to_writer(&mut bytes, def)?;
        if bytes.len() > (8 << 20) + 32 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let (hash, body) = bytes.split_at_mut(32);
        hash.copy_from_slice(&Sha256::digest(body));
        crate::desktop::write(file, &bytes)
    }
    fn restore(&self, path: &Path) -> Option<(u64, usize)> {
        let bytes = crate::desktop::read(path, (8 << 20) + 32).ok()?;
        let (hash, body) = bytes.split_at_checked(32)?;
        if Sha256::digest(body)[..] != *hash {
            return None;
        }
        let def: Definition = serde_json::from_slice(body).ok()?;
        drop(bytes);
        if def.behavior != self.behavior || def.snapshot.is_some() {
            return None;
        }
        let count = def.payload.len();
        let modified = path
            .metadata()
            .ok()?
            .modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis() as u64;
        let compiled = Set::compile(def)?;
        *self.value.write().ok()? = compiled;
        Some((modified.min(now()), count))
    }
}
impl Policy {
    /// The cache file of each of the policy's rule sets, under `home`.
    pub(crate) fn rule_cache_files(&self, home: &Path) -> std::collections::HashSet<PathBuf> {
        self.sources
            .iter()
            .map(|(name, remote)| remote.cache(home, name))
            .collect()
    }
    pub(crate) fn attach_rules(&self, home: &Path) {
        for (name, source) in &self.sources {
            let path = source.cache(home, name);
            if source.file.set(path.clone()).is_err() {
                continue;
            }
            // External definitions already come from Swift. It may have just
            // downloaded a newer body that won't be persisted until apply succeeds.
            if !source.bundled {
                if let Some(updated) = path
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                {
                    let count = self
                        .providers
                        .read()
                        .ok()
                        .and_then(|m| m[name]["ruleCount"].as_u64())
                        .unwrap_or(0);
                    self.note_update(
                        name,
                        (updated.as_millis() as u64).min(now()),
                        &json!({"entries":count}),
                    );
                } else {
                    source.next.store(now() + 300_000, Ordering::Relaxed);
                }
            } else if let Some((updated, count)) = source.restore(&path) {
                self.note_update(name, updated, &json!({"entries":count}));
            }
        }
    }
    fn note_update(&self, name: &str, time: u64, report: &Value) {
        let Some(remote) = self.sources.get(name) else {
            return;
        };
        remote.next.store(
            time.saturating_add(remote.interval * 1000),
            Ordering::Relaxed,
        );
        if let Ok(mut map) = self.providers.write() {
            map[name]["ruleCount"] = report["entries"].clone();
            map[name]["updatedAt"] = json!(crate::rest::timestamp(time as i64));
            if let Some(skipped) = report.get("skipped") {
                map[name]["skipped"] = skipped.clone()
            }
        }
    }
    pub(crate) async fn refresh_rule(&self, name: &str) -> Result<(), ()> {
        let remote = self.sources.get(name).ok_or(())?;
        let report = remote.update(self).await?;
        self.note_update(name, now(), &report);
        Ok(())
    }
}

impl Core {
    pub(crate) fn attach_rules(&self, home: &Path) {
        if self.state.rule_home.set(home.to_owned()).is_err() {
            return;
        }
        if let Ok(p) = self.state.policy.read().map(|p| p.clone()) {
            p.attach_rules(home)
        }
        let state = Arc::downgrade(&self.state);
        self.worker().spawn(async move {
            loop {
                // One at a time, keep startup independent of network access.
                tokio::time::sleep(Duration::from_secs(30)).await;
                let Some(state) = state.upgrade() else { break };
                if !*state.network.borrow() {
                    continue;
                }
                let Some(policy) = state.policy.read().ok().map(|p| p.clone()) else {
                    continue;
                };
                let Some((name, remote)) = policy
                    .sources
                    .iter()
                    .filter(|(_, r)| r.next.load(Ordering::Relaxed) <= now())
                    .min_by_key(|(_, r)| r.next.load(Ordering::Relaxed))
                else {
                    continue;
                };
                remote.next.store(now() + 300_000, Ordering::Relaxed);
                if policy.refresh_rule(name).await.is_ok()
                    && state.policy.read().is_ok_and(|p| Arc::ptr_eq(&p, &policy))
                {
                    state.reload.send_replace(());
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refresh_preserves_the_cache_format_and_last_valid_rules() {
        let home =
            std::env::temp_dir().join(format!("ar-refresh-{}-{}", std::process::id(), now()));
        let path = home.join("cache");
        let body = "# test\n+.Mixed.Test\nexact.test\n.CHILD.TEST\n*.star.test\njoin.test\n.JOIN.TEST\njoin.test";
        let (report, _) = Remote::prepare(body.into(), "domain", "text", Some(&path)).unwrap();
        assert_eq!(report["entries"], 7);
        let bytes = std::fs::read(&path).unwrap();
        let payload = json!({"behavior":"domain","payload":["+.Mixed.Test","exact.test",".CHILD.TEST","*.star.test","join.test",".JOIN.TEST","join.test"]});
        assert_eq!(&bytes[32..], serde_json::to_vec(&payload).unwrap());
        assert_eq!(&bytes[..32], &Sha256::digest(&bytes[32..])[..]);
        for invalid in ["# empty", "+.*.bad", "a.*foo", "not a domain", "bad..test"] {
            assert!(Remote::prepare(invalid.into(), "domain", "text", Some(&path)).is_none());
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let r = Remote::new(
            String::new(),
            "domain".into(),
            "text".into(),
            Set::Classical(vec![]),
            None,
            true,
        );
        assert_eq!(r.restore(&path).unwrap().1, 7);
        let guard = r.value.read().unwrap();
        let Set::Domains { index, stars } = &*guard else {
            panic!()
        };
        assert_eq!(stars, &["*.star.test"]);
        assert_eq!(index.entries.len(), 4);
        for name in [
            "mixed.test",
            "a.b.mixed.test",
            "exact.test",
            "a.child.test",
            "join.test",
            "a.join.test",
        ] {
            assert!(index.matches(name), "{name}");
        }
        for name in ["child.test", "a.exact.test", "notmixed.test", "test"] {
            assert!(!index.matches(name), "{name}");
        }
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn manual_refresh_cache_is_checked_and_bound_to_exact_source() {
        let home = std::env::temp_dir().join(format!("ar-rules-{}-{}", std::process::id(), now()));
        let cfg = json!({"version":1,"rules":"RULE-SET,x,DIRECT\nMATCH,REJECT","ruleSets":{"x":{"behavior":"domain","payload":["old.test"]}},"ruleSources":{"x":["https://example.test/a","text"]}});
        let policy = Policy::compile(&cfg.to_string()).unwrap();
        policy.attach_rules(&home);
        let r = &policy.sources["x"];
        let def = json!({"behavior":"domain","payload":["new.test","also.test"]});
        Remote::save(&r.cache(&home, "x"), &def).unwrap();
        let updated = Policy::compile(&cfg.to_string()).unwrap();
        updated.attach_rules(&home);
        assert_eq!(updated.providers.read().unwrap()["x"]["ruleCount"], 1);
        assert_eq!(r.restore(&r.cache(&home, "x")).unwrap().1, 2);
        let file = r.cache(&home, "x");
        std::fs::write(&file, b"broken").unwrap();
        assert!(r.restore(&file).is_none());
        assert_ne!(file, r.cache(&home, "y"));
        std::fs::remove_dir_all(home).unwrap();
    }
}

#[cfg(all(test, target_vendor = "apple"))]
#[path = "../../bench/ios/rules.rs"]
mod memory;
