// R1: use only names assigned by the source importer. A manually entered
// "name · id" is not evidence that a node came from that subscription.
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_MOVES: usize = 2000;
pub(crate) type Endpoint = (String, String, String, u64); // source, protocol, server, port

#[derive(Default)]
pub(crate) struct Sources {
    endpoints: HashMap<String, Endpoint>,
    pub moves: BTreeMap<String, String>,
    /// PL2-M1: the node names the configuration itself points at (group
    /// members and initial choices, chain landings and entries), as written,
    /// before any move. The core remembers their endpoints so that a rename
    /// it did not see (while it was off, or one the host has not saved yet)
    /// is followed at the next start.
    pub referenced: BTreeSet<String>,
}

fn fold(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

// An ambiguous endpoint is useful only when exactly one candidate matches
// after punctuation and case folding. Otherwise leave the reference missing.
fn unique<'a>(name: &str, options: &[&'a str]) -> Option<&'a str> {
    if options.len() == 1 {
        return Some(options[0]);
    }
    let want = fold(name);
    let mut matches = options
        .iter()
        .copied()
        .filter(|candidate| fold(candidate) == want);
    let found = matches.next()?;
    matches.next().is_none().then_some(found)
}

/// R1's rule for vanished names: each `(name, endpoint)` of `vanished` moves
/// to the only node of `endpoints` with the same source, protocol, server and
/// port that `known` did not hold before (or to the one whose folded name
/// matches), and a successor claimed by several names keeps only the one
/// that matches it the same way. Answers vanished name -> successor.
fn successors<'a>(
    vanished: impl Iterator<Item = (&'a String, &'a Endpoint)>,
    endpoints: &'a HashMap<String, Endpoint>,
    known: impl Fn(&str) -> bool,
) -> HashMap<&'a str, &'a str> {
    let mut fresh: HashMap<_, Vec<&str>> = HashMap::new();
    for (name, key) in endpoints {
        if !known(name) {
            fresh.entry(key).or_default().push(name);
        }
    }
    let mut claims: HashMap<&str, Vec<&str>> = HashMap::new();
    for (name, key) in vanished {
        if let Some(to) = fresh.get(key).and_then(|c| unique(name, c)) {
            claims.entry(to).or_default().push(name);
        }
    }
    claims
        .iter()
        .filter_map(|(&to, from)| Some((unique(to, from)?, to)))
        .collect()
}

impl Sources {
    /// The node names the configuration's own groups and chains point at,
    /// as written: those of `root` and of its AppRoute profile, not the
    /// groups the core adds (自动选择, 节点选择).
    pub fn references(root: &Map<String, Value>) -> BTreeSet<String> {
        let parsed;
        let profile = match root.get("appProfile") {
            Some(Value::String(text)) => {
                parsed = serde_json::from_str::<Value>(text).ok();
                parsed.as_ref().and_then(Value::as_object)
            }
            other => other.and_then(Value::as_object),
        };
        let mut names = BTreeSet::new();
        for map in std::iter::once(root).chain(profile) {
            let list = |key: &str| map.get(key).and_then(Value::as_array).into_iter().flatten();
            for group in list("groups") {
                let members = group.get("members").and_then(Value::as_array);
                for v in members.into_iter().flatten().chain(group.get("initial")) {
                    names.extend(v.as_str().map(str::to_owned));
                }
            }
            for chain in list("chains") {
                for key in ["node", "via"] {
                    names.extend(chain.get(key).and_then(Value::as_str).map(str::to_owned));
                }
            }
        }
        names
    }

    pub fn collect(
        nodes: &[Value],
        origins: &HashMap<String, String>,
        previous: Option<&Sources>,
    ) -> Self {
        let endpoints = nodes
            .iter()
            .filter_map(|n| {
                let name = n["name"].as_str()?;
                let id = origins.get(name)?;
                let kind = match n["type"].as_str()? {
                    "hy2" => "hysteria2",
                    other => other,
                };
                Some((
                    name.to_owned(),
                    (
                        id.clone(),
                        kind.to_ascii_lowercase(),
                        n["server"].as_str()?.to_ascii_lowercase(),
                        n["port"].as_u64()?,
                    ),
                ))
            })
            .collect::<HashMap<_, _>>();
        let Some(old) = previous else {
            return Self {
                endpoints,
                ..Self::default()
            };
        };
        let present: HashSet<_> = nodes.iter().filter_map(|n| n["name"].as_str()).collect();
        let current = successors(
            old.endpoints
                .iter()
                .filter(|(name, _)| !present.contains(name.as_str())),
            &endpoints,
            |name| old.endpoints.contains_key(name),
        );
        let mut moves = BTreeMap::new();
        for (from, via) in &old.moves {
            if present.contains(from.as_str()) {
                continue;
            }
            let to = current.get(via.as_str()).copied().unwrap_or(via);
            if endpoints.get(to).is_some_and(|endpoint| {
                old.endpoints
                    .get(via)
                    .is_some_and(|prior| prior.0 == endpoint.0)
            }) {
                moves.insert(from.clone(), to.to_owned());
            }
        }
        for (from, to) in current {
            moves.insert(from.to_owned(), to.to_owned());
        }
        let mut counts = HashMap::<_, usize>::new();
        for to in moves.values() {
            *counts.entry(&endpoints[to].0).or_default() += 1;
        }
        moves.retain(|_, to| counts[&endpoints[to].0] <= MAX_MOVES);
        Self {
            endpoints,
            moves,
            ..Self::default()
        }
    }

    /// PL2-M1: a first compile (no previous policy) also moves each name the
    /// core remembers (src/selections.rs) that none of `nodes` has to the only
    /// node with its endpoint (or the one whose folded name matches), before
    /// groups and chains are built. Remembered names that share an endpoint
    /// are names one node went by (a choice moved to a renamed node while the
    /// profile still names the old one), so they may all move to it.
    pub fn follow_remembered(&mut self, remembered: &HashMap<String, Endpoint>, nodes: &[Value]) {
        let present: HashSet<_> = nodes.iter().filter_map(|n| n["name"].as_str()).collect();
        let mut candidates: HashMap<&Endpoint, Vec<&str>> = HashMap::new();
        for (name, endpoint) in &self.endpoints {
            candidates.entry(endpoint).or_default().push(name);
        }
        let mut followed = Vec::new();
        for (name, endpoint) in remembered {
            if present.contains(name.as_str()) || self.moves.contains_key(name) {
                continue;
            }
            if let Some(to) = candidates.get(endpoint).and_then(|c| unique(name, c)) {
                followed.push((name.clone(), to.to_owned()));
            }
        }
        self.moves.extend(followed);
    }

    /// A subscription node's source, protocol, server and port, as the
    /// rename rules compare them, when no other node has the same: a saved
    /// one shared with a node that stays could later be taken for its
    /// successor.
    pub fn fingerprint(&self, name: &str) -> Option<&Endpoint> {
        let e = self.endpoints.get(name)?;
        (self.endpoints.values().filter(|v| *v == e).count() == 1).then_some(e)
    }

    /// PL2-M1: where saved names that no node has now went, by `collect`'s
    /// rules, when no previous policy says so (a cold start, or a node
    /// missing from the previous policy too). `vanished` holds each such
    /// name's endpoint from when it was saved; `known` names the nodes known
    /// to have existed before, which are never taken for a renamed one.
    pub fn follow(
        &self,
        vanished: &HashMap<String, Endpoint>,
        known: impl Fn(&str) -> bool,
    ) -> HashMap<String, String> {
        successors(vanished.iter(), &self.endpoints, |name| {
            vanished.contains_key(name) || known(name)
        })
        .into_iter()
        .map(|(from, to)| (from.to_owned(), to.to_owned()))
        .collect()
    }

    pub fn original<'a>(&'a self, name: &'a str) -> Option<(&'a str, &'a str)> {
        let id = self.endpoints.get(name)?.0.as_str();
        Some((name.strip_suffix(id)?.strip_suffix(" · ")?, id))
    }

    pub fn report(&self) -> BTreeMap<&str, Vec<Value>> {
        let mut reports = BTreeMap::<_, Vec<_>>::new();
        for (from, to) in &self.moves {
            if let Some((label, id)) = self.original(to) {
                if let Some(old) = from.strip_suffix(id).and_then(|s| s.strip_suffix(" · ")) {
                    reports
                        .entry(id)
                        .or_default()
                        .push(json!({"from":old,"to":label}));
                }
            }
        }
        reports
    }

    pub fn moved<'a>(&'a self, name: &'a str) -> &'a str {
        self.moves.get(name).map(String::as_str).unwrap_or(name)
    }

    // Apply a temporary projection until the app persists NodeRenames.
    pub fn project(&self, root: &mut Map<String, Value>) {
        if self.moves.is_empty() {
            return;
        }
        let replace = |v: &mut Value| {
            if let Some(next) = v.as_str().and_then(|s| self.moves.get(s)) {
                *v = json!(next);
            }
        };
        for group in root
            .get_mut("groups")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if let Some(v) = group.get_mut("initial") {
                replace(v);
            }
            if let Some(members) = group.get_mut("members").and_then(Value::as_array_mut) {
                let mut seen = HashSet::new();
                members.retain_mut(|value| {
                    replace(value);
                    seen.insert(value.clone())
                });
            }
        }
        for chain in root
            .get_mut("chains")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            for key in ["node", "via"] {
                if let Some(v) = chain.get_mut(key) {
                    replace(v);
                }
            }
        }
    }
}
