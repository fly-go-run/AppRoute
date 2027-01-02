// Resolve exactly two hops. The landing owns a strong reference to its entry.
// Automatic groups exclude all landings, so this can never form an Arc cycle.
use crate::policy::{valid_name, Exit, Node, Protocol};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub node: String,
    pub via: String,
}

pub fn prepare(nodes: &[Node], defs: Vec<Definition>) -> Result<HashMap<String, String>, String> {
    let mut chains = HashMap::new();
    for d in defs.into_iter().chain(nodes.iter().filter_map(|n| {
        Some(Definition {
            node: n.name.clone(),
            via: n.dialer.clone()?,
        })
    })) {
        if !valid_name(&d.node)
            || !valid_name(&d.via)
            || matches!(
                d.via.as_str(),
                crate::defaults::SELECT | "DIRECT" | "REJECT"
            )
            || chains.insert(d.node, d.via).is_some()
        {
            return Err("invalid chain or duplicate landing".into());
        }
    }
    if chains.values().any(|s| chains.contains_key(s)) {
        return Err("cyclic or multi-level chain".into());
    }
    Ok(chains)
}

pub fn bind(
    chains: HashMap<String, String>,
    nodes: &HashMap<String, Arc<Node>>,
    exits: &HashMap<String, Exit>,
    app: bool,
) -> Result<Vec<Value>, String> {
    let mut status = Vec::new();
    let landings: HashSet<_> = chains.keys().collect();
    for (name, entry) in &chains {
        let mut item = json!({"node":name,"via":entry});
        if let Some(node) = nodes.get(name) {
            let via = match exits.get(entry) {
                _ if matches!(node.kind, Protocol::Tuic | Protocol::Hysteria2) => {
                    if !app {
                        return Err("udp-landing".into());
                    }
                    item["problem"] = json!("udp-landing");
                    Exit::Reject
                }
                Some(Exit::Proxy(n)) if !landings.contains(&n.name) => Exit::Proxy(n.clone()),
                Some(Exit::Group(g)) if g.can_be_entry() => Exit::Group(g.clone()),
                Some(Exit::Reject) if entry != "REJECT" => {
                    item["problem"] = json!("empty-entry");
                    Exit::Reject
                }
                None => {
                    item["problem"] = json!("missing-via");
                    Exit::Reject
                }
                _ => return Err("chain requires one node or automatic group".into()),
            };
            node.entry.set(via).map_err(|_| "duplicate chain")?;
        } else {
            item["problem"] = json!("unused");
        }
        status.push(item);
    }
    status.sort_by(|a, b| a["node"].as_str().cmp(&b["node"].as_str()));
    Ok(status)
}
impl Node {
    pub fn entry_node(&self) -> std::io::Result<Option<Arc<Node>>> {
        match self.entry.get().map(|e| e.choice(false)) {
            None => Ok(None),
            Some((Exit::Proxy(n), automatic)) => {
                // An automatic group used only as an entry is never routed
                // to directly. Count this use so it keeps probing when idle.
                if let Some(group) = automatic {
                    group.touch();
                }
                Ok(Some(n.clone()))
            }
            _ => Err(std::io::ErrorKind::PermissionDenied.into()),
        }
    }
    /// Whether a measurement of `old`, this node before an apply, still holds:
    /// the same configuration, reached through the same entry. Unlike
    /// `entry_node` this does not count as a use of an entry group.
    pub(crate) fn same_path(&self, old: &Self) -> bool {
        fn entry(node: &Node) -> Option<[u8; 32]> {
            match node.entry.get()?.choice(false).0 {
                Exit::Proxy(n) => Some(n.config_id),
                _ => None,
            }
        }
        self.config_id == old.config_id && entry(self) == entry(old)
    }
    pub fn supports_udp(&self) -> bool {
        if self.udp == Some(false) || matches!(self.entry.get(), Some(Exit::Reject)) {
            return false;
        }
        match self.kind {
            Protocol::Http => false,
            Protocol::Ss | Protocol::Socks5 => self.entry.get().is_none(),
            _ => true,
        }
    }
}
