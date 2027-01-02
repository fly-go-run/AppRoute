//! PL2-M1: the manual choices of select groups, one implementation for every
//! target. The host only says where: the Mac extension's and the router's
//! home, the iOS App Group home, or Android's source store, sealed with its
//! key (PL2 D1). A choice whose group or member is missing now is kept
//! (PL2 D2): the group uses its default until the member is back. A choice
//! of a subscription node, and every subscription node the configuration's
//! groups and chains point at, also keeps the node's source, protocol,
//! server and port, so a node renamed while the core was off, or by an
//! update whose new names the host has not saved, is followed at the next
//! start by the same rules as a live update (src/import/renames.rs), before
//! groups and chains are built (`Policy::compile_cold`).
use crate::{desktop, group::Group, import::renames::Endpoint, policy::Policy, store::Store};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    path::Path,
    sync::Mutex,
};

/// `{"version":2,"selections":{group:member},"nodes":{member:{"source",
/// "type","server","port"}}}` in the store's format (src/store.rs).
pub(crate) const FILE: &str = "selections.v2.json";
/// The Mac extension's and the router's file before PL2-M1: plain
/// `{"version":1,"selections":{...}}`. Never written again; see `Legacy`.
pub(crate) const LEGACY: &str = "selections.v1.json";
const VERSION: u64 = 2;

/// What becomes of the version 1 file beside the store.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Legacy {
    /// Its choices go into the version 2 file, for every group that file
    /// has none for, and once that file holds them the old one is deleted.
    /// A device that ran the first PL2-M1 build (which kept it) has
    /// nothing left to merge and loses only the old file. One that cannot
    /// be read, or a version 2 file that cannot be written, keeps it.
    Remove,
    /// Read only while there is no version 2 file, and kept: the router,
    /// whose rollback daemon (the Rust one before PL2-M1) reads it.
    Keep,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Node {
    source: String,
    #[serde(rename = "type")]
    kind: String,
    server: String,
    port: u64,
}
impl Node {
    fn of(e: &Endpoint) -> Self {
        Self {
            source: e.0.clone(),
            kind: e.1.clone(),
            server: e.2.clone(),
            port: e.3,
        }
    }
    fn endpoint(&self) -> Endpoint {
        (
            self.source.clone(),
            self.kind.clone(),
            self.server.clone(),
            self.port,
        )
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Saved {
    version: u64,
    selections: BTreeMap<String, String>,
    #[serde(default)]
    nodes: BTreeMap<String, Node>,
}
impl Saved {
    fn empty() -> Self {
        Self {
            version: VERSION,
            selections: BTreeMap::new(),
            nodes: BTreeMap::new(),
        }
    }
    /// The fingerprint of every chosen subscription node and of every one
    /// the configuration points at: its endpoint now when no other node
    /// shares it, or the saved one while it is missing.
    fn fingerprints(&self, policy: &Policy) -> BTreeMap<String, Node> {
        self.selections
            .values()
            .chain(&policy.subscriptions.referenced)
            .filter_map(|member| {
                let node = if policy.nodes.contains_key(member) {
                    Node::of(policy.subscriptions.fingerprint(member)?)
                } else {
                    self.nodes.get(member)?.clone()
                };
                Some((member.clone(), node))
            })
            .collect()
    }
}

/// What a first compile follows renames by (`Policy::compile_cold`): the
/// saved endpoints, none from a file that cannot be read.
pub(crate) fn remembered(store: &Store) -> HashMap<String, Endpoint> {
    store
        .read(FILE)
        .and_then(|bytes| serde_json::from_slice::<Saved>(&bytes).ok())
        .filter(|saved| saved.version == VERSION)
        .into_iter()
        .flat_map(|saved| saved.nodes)
        .map(|(name, node)| (name, node.endpoint()))
        .collect()
}

pub(crate) struct Selections {
    store: Store,
    saved: Mutex<Saved>,
    /// False for a file of another format version, which stays as it is,
    /// or one that cannot be read at all.
    writable: bool,
}

/// Keeps a copy of unreadable bytes before the next write replaces them.
fn keep(path: &Path, bytes: &[u8]) -> bool {
    let backup = path.with_extension(format!("corrupt-{}", blake3::hash(bytes).to_hex()));
    fs::hard_link(path, &backup).is_ok()
        || desktop::read(&backup, crate::store::LIMIT).is_ok_and(|v| v == *bytes)
}

/// The choices of the version 1 file beside the store; none when there is
/// no such file or it cannot be read.
fn legacy(dir: &Path) -> Option<BTreeMap<String, String>> {
    #[derive(Deserialize)]
    struct V1 {
        version: u8,
        selections: BTreeMap<String, String>,
    }
    let v1: V1 = serde_json::from_slice(&desktop::read(&dir.join(LEGACY), 4 << 20).ok()?).ok()?;
    (v1.version == 1).then_some(v1.selections)
}

impl Selections {
    pub fn open(store: Store, old: Legacy) -> Self {
        let path = store.path(FILE);
        let (mut saved, writable, mut migrated) = match desktop::read(&path, crate::store::LIMIT) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => match legacy(store.data_dir()) {
                Some(selections) if old == Legacy::Keep => (
                    Saved {
                        selections,
                        ..Saved::empty()
                    },
                    true,
                    true,
                ),
                _ => (Saved::empty(), true, false),
            },
            Err(_) => (Saved::empty(), false, false),
            Ok(bytes) => {
                let value = store
                    .open_bytes(FILE, &bytes)
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
                match value {
                    // Another version's file stays untouched.
                    Some(v) if v.get("version").is_some_and(|n| *n != VERSION) => {
                        (Saved::empty(), false, false)
                    }
                    Some(v) => match serde_json::from_value::<Saved>(v) {
                        Ok(saved) => (saved, true, false),
                        Err(_) => (Saved::empty(), keep(&path, &bytes), false),
                    },
                    None => (Saved::empty(), keep(&path, &bytes), false),
                }
            }
        };
        // The version 2 file wins for every group it has a choice for: it is
        // newer, and holds all of the old file once that was merged.
        let merge = (old == Legacy::Remove && writable)
            .then(|| legacy(store.data_dir()))
            .flatten();
        if let Some(choices) = &merge {
            for (group, member) in choices {
                if !saved.selections.contains_key(group) {
                    saved.selections.insert(group.clone(), member.clone());
                    migrated = true;
                }
            }
        }
        let s = Self {
            store,
            saved: Mutex::new(saved),
            writable,
        };
        let held = !migrated || s.save(&s.saved.lock().unwrap()).is_ok();
        if held && merge.is_some() {
            let _ = desktop::remove_legacy(s.store.data_dir(), LEGACY);
        }
        s
    }

    fn save(&self, saved: &Saved) -> io::Result<()> {
        if !self.writable {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.store.write(FILE, &serde_json::to_vec(saved)?)
    }

    /// Applies the saved choices to a policy about to take effect, after
    /// following renamed nodes: the moves a live update found, else, for a
    /// node no policy since the save has seen, its saved endpoint. A choice
    /// that cannot be applied stays saved. `previous` is the policy in
    /// effect until now, none on a start.
    pub fn restore(&self, policy: &Policy, previous: Option<&Policy>) {
        let mut saved = self.saved.lock().unwrap();
        let vanished: HashMap<String, Endpoint> = saved
            .nodes
            .iter()
            .filter(|(name, _)| {
                !policy.nodes.contains_key(*name) && policy.subscriptions.moved(name) == *name
            })
            .map(|(name, node)| (name.clone(), node.endpoint()))
            .collect();
        let followed = if vanished.is_empty() {
            HashMap::new()
        } else {
            policy.subscriptions.follow(&vanished, |name| {
                previous.is_some_and(|p| p.nodes.contains_key(name))
            })
        };
        let mut changed = false;
        for member in saved.selections.values_mut() {
            let next = followed
                .get(member.as_str())
                .cloned()
                .unwrap_or_else(|| policy.subscriptions.moved(member).to_owned());
            if next != *member {
                *member = next;
                changed = true;
            }
        }
        for (group, member) in &saved.selections {
            if let Some(g) = policy.groups.get(group) {
                let _ = g.select(member);
            }
        }
        let nodes = saved.fingerprints(policy);
        if nodes != saved.nodes {
            saved.nodes = nodes;
            changed = true;
        }
        if changed {
            let _ = self.save(&saved);
        }
    }

    /// The saved choices on a candidate policy (src/candidate.rs): like
    /// `restore`, but nothing is saved and no choice is renamed here.
    pub fn show(&self, policy: &Policy) {
        for (group, member) in &self.saved.lock().unwrap().selections {
            if let Some(g) = policy.groups.get(group) {
                let _ = g.select(policy.subscriptions.moved(member));
            }
        }
    }

    /// Selects `member` and saves the choice first; a choice that cannot be
    /// saved is not made.
    pub fn select(&self, group: &Group, member: &str, policy: &Policy) -> Result<bool, String> {
        let mut saved = self.saved.lock().unwrap();
        group.check_selection(member)?;
        self.record(&mut saved, &group.name, member, policy)?;
        group.select(member)
    }

    /// Saves a choice that cannot be applied now (PL2 D2): a host's choice
    /// made while the core was off, whose group or member is missing.
    pub fn keep(&self, group: &str, member: &str, policy: &Policy) -> Result<(), String> {
        let mut saved = self.saved.lock().unwrap();
        self.record(&mut saved, group, member, policy)
    }

    fn record(
        &self,
        saved: &mut Saved,
        group: &str,
        member: &str,
        policy: &Policy,
    ) -> Result<(), String> {
        let mut next = saved.clone();
        next.selections.insert(group.to_owned(), member.to_owned());
        next.nodes = next.fingerprints(policy);
        if next.selections != saved.selections || next.nodes != saved.nodes {
            self.save(&next)
                .map_err(|_| "cannot save group selection")?;
            *saved = next;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(name: &str) -> std::path::PathBuf {
        let home = std::env::temp_dir().join(format!(
            "ar-choices-{name}-{}-{}",
            std::process::id(),
            crate::control::now()
        ));
        fs::create_dir(&home).unwrap();
        home
    }

    #[test]
    fn recover_unparseable_choices_without_replacing_future_formats() {
        let home = home("recover");
        let policy = Policy::compile(r#"{"version":1,"groups":[{"name":"pick","type":"select","initial":"REJECT","members":["REJECT","DIRECT"]}],"rules":"MATCH,pick"}"#).unwrap();
        let store = Store::open(&home, None).unwrap();
        let path = store.path(FILE);
        fs::write(&path, b"truncated").unwrap();
        let s = Selections::open(store.clone(), Legacy::Remove);
        assert!(s.select(&policy.groups["pick"], "DIRECT", &policy).unwrap());
        assert!(fs::read_dir(&home)
            .unwrap()
            .any(|entry| fs::read(entry.unwrap().path()).unwrap() == b"truncated"));
        store
            .write(FILE, br#"{"version":3,"selections":{}}"#)
            .unwrap();
        let next = fs::read(&path).unwrap();
        let future = Selections::open(store, Legacy::Remove);
        assert!(future
            .select(&policy.groups["pick"], "REJECT", &policy)
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), next);
        fs::remove_dir_all(&home).unwrap();
    }

    const PICK: &str = r#"{"version":1,"groups":[{"name":"pick","type":"select","initial":"REJECT","members":["REJECT","DIRECT"]}],"rules":"MATCH,pick"}"#;

    fn saved(store: &Store) -> Value {
        serde_json::from_slice::<Value>(&store.read(FILE).unwrap()).unwrap()["selections"].clone()
    }

    #[test]
    fn version_one_file_is_deleted_once_its_choices_are_saved() {
        let home = home("legacy");
        let v1 = br#"{"version":1,"selections":{"pick":"DIRECT","gone":"x"}}"#;
        fs::write(home.join(LEGACY), v1).unwrap();
        let policy = Policy::compile(PICK).unwrap();
        let store = Store::open(&home, None).unwrap();
        let s = Selections::open(store.clone(), Legacy::Remove);
        assert!(!home.join(LEGACY).exists());
        assert_eq!(
            saved(&store),
            serde_json::json!({"pick":"DIRECT","gone":"x"})
        );
        s.restore(&policy, None);
        assert_eq!(policy.groups["pick"].status()["selected"], "DIRECT");
        s.select(&policy.groups["pick"], "REJECT", &policy).unwrap();

        // A device that ran the first PL2-M1 build kept the old file: the
        // newer file wins for its groups, a group only the old one has
        // comes in, then the old file goes.
        fs::write(
            home.join(LEGACY),
            br#"{"version":1,"selections":{"pick":"DIRECT","other":"y"}}"#,
        )
        .unwrap();
        let again = Selections::open(store.clone(), Legacy::Remove);
        assert!(!home.join(LEGACY).exists());
        assert_eq!(
            saved(&store),
            serde_json::json!({"pick":"REJECT","gone":"x","other":"y"})
        );
        let fresh =
            Policy::compile(&PICK.replace(r#""initial":"REJECT""#, r#""initial":"DIRECT""#))
                .unwrap();
        again.restore(&fresh, None);
        assert_eq!(fresh.groups["pick"].status()["selected"], "REJECT");

        // Nothing left to merge: only the old file goes.
        let before = fs::read(store.path(FILE)).unwrap();
        fs::write(
            home.join(LEGACY),
            br#"{"version":1,"selections":{"pick":"DIRECT"}}"#,
        )
        .unwrap();
        Selections::open(store, Legacy::Remove);
        assert!(!home.join(LEGACY).exists());
        assert_eq!(fs::read(home.join(FILE)).unwrap(), before);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn version_one_file_stays_until_its_choices_can_be_saved() {
        let v1 = br#"{"version":1,"selections":{"pick":"DIRECT"}}"#;
        // A later version's file is never replaced.
        let home = home("legacy-future");
        let store = Store::open(&home, None).unwrap();
        store
            .write(FILE, br#"{"version":3,"selections":{}}"#)
            .unwrap();
        fs::write(home.join(LEGACY), v1).unwrap();
        Selections::open(store, Legacy::Remove);
        assert_eq!(fs::read(home.join(LEGACY)).unwrap(), v1);
        fs::remove_dir_all(&home).unwrap();

        // A store that cannot be read or written (its file is a directory).
        let home = self::home("legacy-unwritable");
        fs::create_dir(home.join(FILE)).unwrap();
        fs::write(home.join(FILE).join("x"), b"").unwrap();
        fs::write(home.join(LEGACY), v1).unwrap();
        let store = Store::open(&home, None).unwrap();
        Selections::open(store.clone(), Legacy::Remove);
        assert_eq!(fs::read(home.join(LEGACY)).unwrap(), v1);
        fs::remove_dir_all(home.join(FILE)).unwrap();
        Selections::open(store.clone(), Legacy::Remove);
        assert!(!home.join(LEGACY).exists());
        assert_eq!(saved(&store), serde_json::json!({"pick":"DIRECT"}));
        fs::remove_dir_all(&home).unwrap();

        // An old file that cannot be read is never deleted.
        let home = self::home("legacy-unreadable");
        fs::write(home.join(LEGACY), b"{\"version\":1,").unwrap();
        Selections::open(Store::open(&home, None).unwrap(), Legacy::Remove);
        assert!(home.join(LEGACY).exists());
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn the_router_reads_version_one_once_and_keeps_it() {
        let home = home("legacy-router");
        let v1 = br#"{"version":1,"selections":{"pick":"DIRECT"}}"#;
        fs::write(home.join(LEGACY), v1).unwrap();
        let store = Store::open(&home, None).unwrap();
        Selections::open(store.clone(), Legacy::Keep);
        assert_eq!(saved(&store), serde_json::json!({"pick":"DIRECT"}));
        assert_eq!(fs::read(home.join(LEGACY)).unwrap(), v1);
        // Not read again once the version 2 file exists.
        fs::write(
            home.join(LEGACY),
            br#"{"version":1,"selections":{"other":"y"}}"#,
        )
        .unwrap();
        Selections::open(store.clone(), Legacy::Keep);
        assert_eq!(saved(&store), serde_json::json!({"pick":"DIRECT"}));
        assert!(home.join(LEGACY).exists());
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_fresh_home_without_a_version_one_file_stays_empty() {
        let home = home("fresh");
        Selections::open(Store::open(&home, None).unwrap(), Legacy::Remove);
        assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
        fs::remove_dir_all(&home).unwrap();
    }
}
