//! The source cache's own files in the host's store (src/store.rs): the
//! subscription bodies (`subscription-<sha256(id\0url)>`), the usage state,
//! cleanup and the one-time import of a host's older cache. Rule
//! definitions are public lists and stay plain in `rust-rule-cache/`, the
//! key every target uses.
use super::Usage;
use crate::{
    desktop,
    rules::Remote,
    store::{checked, keep_unreadable, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const STATE: &str = "sources.v1.json";
const VERSION: u8 = 1;
const SUBSCRIPTION: &str = "subscription-";

fn cache_name(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[derive(Serialize, Deserialize)]
struct State {
    version: u8,
    usage: BTreeMap<String, Usage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LegacySubscription {
    id: String,
    url: String,
    body: String,
    updated_at: Option<u64>,
    /// The quota the older cache kept beside the body (the Mac's).
    #[serde(default)]
    usage: Option<Usage>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LegacyRule {
    name: String,
    url: String,
    behavior: String,
    format: String,
    body: String,
    updated_at: Option<u64>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Legacy {
    #[serde(default)]
    subscriptions: Vec<LegacySubscription>,
    #[serde(default)]
    rule_sets: Vec<LegacyRule>,
}

impl Store {
    pub fn subscription_file(id: &str, url: &str) -> String {
        let key = format!("{id}\0{url}");
        format!("{SUBSCRIPTION}{:x}", Sha256::digest(key.as_bytes()))
    }
    /// The saved usage, and whether it may be written. A file of another
    /// format version stays as it is (a newer app may come back to it), as
    /// does one that cannot be read; unreadable bytes are copied aside
    /// before they are replaced.
    pub(crate) fn load_usage(&self) -> (BTreeMap<String, Usage>, bool) {
        let path = self.path(STATE);
        let bytes = match desktop::read(&path, crate::store::LIMIT) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return (BTreeMap::new(), true),
            Err(_) => return (BTreeMap::new(), false),
        };
        let value = checked(&bytes).and_then(|b| serde_json::from_slice::<Value>(b).ok());
        match value {
            Some(v) if v.get("version").is_some_and(|n| *n != VERSION) => (BTreeMap::new(), false),
            Some(v) => match serde_json::from_value::<State>(v) {
                Ok(state) => (state.usage, true),
                Err(_) => (BTreeMap::new(), keep_unreadable(&path, &bytes)),
            },
            None => (BTreeMap::new(), keep_unreadable(&path, &bytes)),
        }
    }
    pub(crate) fn save_usage(&self, usage: &BTreeMap<String, Usage>) -> io::Result<()> {
        self.ensure_dir()?;
        let body = serde_json::to_vec(&State {
            version: VERSION,
            usage: usage.clone(),
        })?;
        let mut bytes = Sha256::digest(&body).to_vec();
        bytes.extend_from_slice(&body);
        desktop::write(&self.path(STATE), &bytes)
    }
    /// Removes subscription bodies not in `keep` and, given `rules`, rule
    /// definitions not in it. Nothing else in the directory is touched.
    pub(crate) fn cleanup(&self, keep: &HashSet<String>, rules: Option<&HashSet<PathBuf>>) {
        let remove = |dir: &Path, wanted: &dyn Fn(&str, &Path) -> bool, prefix: &str| {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if cache_name(name, prefix)
                    && entry.file_type().is_ok_and(|t| t.is_file())
                    && !wanted(name, &path)
                {
                    let _ = fs::remove_file(path);
                }
            }
        };
        remove(
            self.data_dir(),
            &|name, _| keep.contains(name),
            SUBSCRIPTION,
        );
        if let Some(rules) = rules {
            remove(
                &self.dir().join("rust-rule-cache"),
                &|_, path| rules.contains(path),
                "",
            );
        }
    }
    /// Whether this cache holds a subscription body it can use: one that
    /// opens with its key and has nodes, as `Manager::gather` reads it.
    fn usable_subscription(&self, file: &str) -> bool {
        self.read(file)
            .and_then(|b| String::from_utf8(b).ok())
            .is_some_and(|b| crate::subscription::valid_nodes(&b))
    }

    /// Read-only import of a host's older cache, before a start; importing
    /// again changes nothing. An entry is written, with its old time so its
    /// refresh schedule carries on, where this cache has no body it can use
    /// (none, a damaged one, one sealed with another key); one it can use
    /// is kept. Each written entry is read back. Answers how many entries
    /// were written; an error, after which the host keeps its older cache,
    /// when an entry could not be written or read back (a directory in its
    /// place, a failed write). An older entry this cache could never use
    /// (no nodes, neither HTTP nor HTTPS, a broken rule set) is left out.
    /// Also answers the usage that came with each written body, or with a
    /// body already here that is the same, by cache file, for the source
    /// state (`Host::import`).
    pub fn import(&self, json: &str) -> Result<(usize, Vec<(String, Usage)>), String> {
        let legacy: Legacy = serde_json::from_str(json).map_err(|_| "invalid legacy sources")?;
        let stamp = |path: &Path, at: Option<u64>| {
            if let Some(ms) = at {
                let time = UNIX_EPOCH
                    .checked_add(Duration::from_millis(ms))
                    .unwrap_or_else(SystemTime::now);
                let _ = fs::File::options()
                    .write(true)
                    .open(path)
                    .and_then(|f| f.set_modified(time.min(SystemTime::now())));
            }
        };
        let mut written = 0;
        let mut usage = Vec::new();
        for s in legacy.subscriptions {
            let url = s.url.trim();
            if !super::valid_subscription_url(url) || !crate::subscription::valid_nodes(&s.body) {
                continue;
            }
            let file = Self::subscription_file(&s.id, url);
            if self.usable_subscription(&file) {
                // The same body, imported by an earlier try that failed
                // after it: its quota still comes along, unless the source
                // state has one (`Manager::import_usage`). A newer body's
                // quota is never replaced by an older one.
                if self.read(&file).as_deref() == Some(s.body.as_bytes()) {
                    usage.extend(s.usage.map(|quota| (file, quota)));
                }
                continue;
            }
            self.write(&file, s.body.as_bytes())
                .map_err(|_| "cannot save subscription cache")?;
            stamp(&self.path(&file), s.updated_at);
            if !self.usable_subscription(&file) {
                return Err("subscription cache unreadable after the import".into());
            }
            written += 1;
            usage.extend(s.usage.map(|quota| (file, quota)));
        }
        for r in legacy.rule_sets {
            if !super::valid_rule_url(&r.url) {
                continue;
            }
            let usable =
                |def: &Value| def["behavior"] == r.behavior.as_str() && def["payload"].is_array();
            let cached = |path: &Path| {
                crate::store::read_checked(path)
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .is_some_and(|def| usable(&def))
            };
            let path = Remote::cache_path(self.dir(), &r.name, &r.url, &r.behavior, &r.format);
            let Ok(def) = serde_json::from_str::<Value>(&r.body) else {
                continue;
            };
            if !usable(&def) || cached(&path) {
                continue;
            }
            Remote::save(&path, &def).map_err(|_| "cannot save rule cache")?;
            stamp(&path, r.updated_at);
            if !cached(&path) {
                return Err("rule cache unreadable after the import".into());
            }
            written += 1;
        }
        Ok((written, usage))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Manager, Pending};
    use super::*;
    use serde_json::{json, Map};

    fn file(dir: &Path, body: &[u8]) {
        let mut bytes = Sha256::digest(body).to_vec();
        bytes.extend_from_slice(body);
        fs::write(dir.join(STATE), bytes).unwrap();
    }
    // A download with a quota, committed: the state file is written then.
    fn commit_usage(m: &Manager) {
        let file = Store::subscription_file("a", "https://example.com/a");
        let used = Usage {
            used: Some(1),
            ..Default::default()
        };
        let pending = Pending {
            subscriptions: vec![(file, "a".into(), used)],
            rules: Vec::new(),
            listed: Vec::new(),
            offline: true,
        };
        let mut bodies = Map::new();
        bodies.insert("a".into(), json!("socks5://198.51.100.4:1080#a\n"));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(m.commit(pending, bodies, Map::new(), None))
            .unwrap();
    }

    // The older cache fills in what this one cannot use, never what it can;
    // an entry that cannot be written fails the import (the host keeps its
    // older cache), and importing again changes nothing.
    #[test]
    fn import_replaces_only_what_the_cache_cannot_use() {
        let dir =
            std::env::temp_dir().join(format!("approute-source-import-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = Store::open(&dir, Some(&[7u8; 32])).unwrap();
        let url = "https://example.com/a";
        let body = "socks5://198.51.100.4:1080#a\n";
        let rule = r#"{"behavior":"domain","payload":["example.com"]}"#;
        let request = json!({
            "subscriptions": [
                {"id": "a", "url": url, "body": body, "updatedAt": 1_000_000_000_000u64},
                {"id": "none", "url": "https://example.com/n", "body": "<html>"},
            ],
            "ruleSets": [
                {"name": "r", "url": url, "behavior": "domain", "format": "text", "body": rule},
                {"name": "plain", "url": "http://example.com/r", "behavior": "domain", "format": "text", "body": rule}
            ],
        })
        .to_string();
        let file = Store::subscription_file("a", url);
        let rules = Remote::cache_path(&dir, "r", url, "domain", "text");

        assert_eq!(store.import(&request).map(|(n, _)| n), Ok(2));
        assert_eq!(store.read(&file).unwrap(), body.as_bytes());
        assert_eq!(
            store.modified(&file).unwrap(),
            UNIX_EPOCH + Duration::from_millis(1_000_000_000_000)
        );
        assert!(!store
            .path(&Store::subscription_file("none", "https://example.com/n"))
            .exists());
        assert_eq!(
            store.import(&request).map(|(n, _)| n),
            Ok(0),
            "importing again changes nothing"
        );

        // A usable body of its own (a later download) is kept.
        let newer = "socks5://198.51.100.5:1080#b\n";
        store.write(&file, newer.as_bytes()).unwrap();
        assert_eq!(store.import(&request).map(|(n, _)| n), Ok(0));
        assert_eq!(store.read(&file).unwrap(), newer.as_bytes());

        // A damaged body, one sealed with another key and a broken rule
        // cache are replaced.
        fs::write(store.path(&file), b"damaged").unwrap();
        fs::write(&rules, b"damaged").unwrap();
        assert_eq!(store.import(&request).map(|(n, _)| n), Ok(2));
        assert_eq!(store.read(&file).unwrap(), body.as_bytes());
        Store::open(&dir, Some(&[8u8; 32]))
            .unwrap()
            .write(&file, newer.as_bytes())
            .unwrap();
        assert_eq!(store.import(&request).map(|(n, _)| n), Ok(1));
        assert_eq!(store.read(&file).unwrap(), body.as_bytes());

        // A directory in its place cannot be replaced: the import fails.
        fs::remove_file(store.path(&file)).unwrap();
        fs::create_dir(store.path(&file)).unwrap();
        fs::write(store.path(&file).join("x"), b"").unwrap();
        assert!(store.import(&request).is_err());
        fs::remove_dir_all(store.path(&file)).unwrap();
        fs::remove_file(&rules).unwrap();
        fs::create_dir(&rules).unwrap();
        fs::write(rules.join("x"), b"").unwrap();
        assert!(store.import(&request).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    // Another version's state is never replaced (a newer app may come back
    // to it); unreadable bytes are copied aside before they are.
    #[test]
    fn source_state_of_another_version_or_unreadable_is_kept() {
        let dir =
            std::env::temp_dir().join(format!("approute-source-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir, None).unwrap();

        let newer = br#"{"version":2,"usage":{},"quota":{"x":1}}"#;
        file(&dir, newer);
        assert_eq!(store.load_usage(), (BTreeMap::new(), false));
        let before = fs::read(dir.join(STATE)).unwrap();
        let m = Manager::new(store.clone());
        commit_usage(&m);
        assert_eq!(
            fs::read(dir.join(STATE)).unwrap(),
            before,
            "newer state kept"
        );
        // A version beyond u8 is another version too, not corruption.
        file(&dir, br#"{"version":300,"usage":{}}"#);
        assert!(!store.load_usage().1);

        let corrupt = b"not a state file";
        fs::write(dir.join(STATE), corrupt).unwrap();
        let (usage, writable) = store.load_usage();
        assert!(usage.is_empty() && writable);
        let backups: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read(backups[0].path()).unwrap(), corrupt);
        commit_usage(&Manager::new(store.clone()));
        let (usage, writable) = store.load_usage();
        assert!(writable && usage.len() == 1, "replaced once a copy is kept");
        fs::remove_dir_all(&dir).unwrap();
    }
}
