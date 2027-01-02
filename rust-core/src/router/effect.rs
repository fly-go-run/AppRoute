//! What a change means for the devices (AG1 step 3), read from the two
//! compiled policies and never from the command's name: whether the owner
//! has to make it, whether traffic may take another way, what `keep` must
//! find working, and a sample of what would move.
use super::{
    agent::{clean, cut, Devices, Names},
    config::Config,
    edits::{sends, DIRECT, REJECT},
    patch::{added, Patch},
};
use crate::{
    defaults::{AUTO, SELECT},
    engine::{choices, State},
    policy::{Flow, Policy},
};
use futures_util::{stream, StreamExt};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::{IpAddr, SocketAddr},
    sync::LazyLock,
    time::Duration,
};

/// Traffic that was not direct goes out directly.
pub(super) const GOES_DIRECT: &str = "goes_direct";
/// Strict mode or 拦截 taken off a device.
pub(super) const LESS_STRICT: &str = "less_strict";

/// As many as the history holds.
const SAMPLE: usize = 256;
/// For all lookups together; what is not known by then is not reported.
const LOOKUPS: Duration = Duration::from_secs(4);
/// More than these `keep` cannot check in its time.
const EXITS: usize = 10;

/// A configuration in effect, or one that would be.
pub(super) struct Side<'a> {
    pub cfg: &'a Config,
    pub policy: &'a Policy,
}

fn members(p: &Policy, group: &str) -> Vec<String> {
    let Some(group) = p.groups.get(group) else {
        return Vec::new();
    };
    if !group.automatic() {
        return vec![group.selected_name().to_owned()];
    }
    let status = group.status();
    let all = status["members"].as_array().into_iter().flatten();
    all.filter_map(|m| m["name"].as_str().map(str::to_owned))
        .collect()
}

/// Whether `name` ends at DIRECT, whatever stands in between. A group that
/// picks by itself counts when it may pick DIRECT.
fn ends_direct(p: &Policy, name: &str, seen: &mut HashSet<String>) -> bool {
    name == DIRECT
        || seen.insert(name.to_owned()) && members(p, name).iter().any(|m| ends_direct(p, m, seen))
}
fn direct(p: &Policy, name: &str) -> bool {
    ends_direct(p, name, &mut HashSet::new())
}

#[derive(Clone, Debug, PartialEq)]
enum End {
    Node(String),
    Direct,
    /// Closed, as a strict flow the rules would send direct is.
    Strict,
    Reject,
}
impl End {
    fn name(&self) -> &str {
        match self {
            Self::Node(n) => n,
            Self::Direct => DIRECT,
            Self::Strict | Self::Reject => REJECT,
        }
    }
}

struct Ask<'a> {
    source: IpAddr,
    host: &'a str,
    port: u16,
    udp: bool,
}

/// Where a device's flow would leave. None: its address decides and is not
/// known (`address`: the lookup's answer, `Some(None)` for none).
fn end(p: &Policy, ask: &Ask, address: Option<Option<IpAddr>>) -> Option<End> {
    let flow = p
        .identify(Flow {
            host: ask.host,
            port: ask.port,
            source: Some(SocketAddr::new(ask.source, 0)),
            in_port: None,
            process: "",
            path: "",
            user: "",
            strict: false,
            udp: ask.udp,
            kind: "TUNNEL",
            in_name: if ask.udp { "tproxy" } else { "redirect" },
        })
        .ok()?;
    if p.gateway_direct(&flow, address.flatten()).is_some() {
        return Some(End::Direct);
    }
    let route: Value = serde_json::from_str(&p.preview(&flow, address)?).ok()?;
    let leaf = route["candidateChain"].as_array()?.last()?.as_str()?;
    Some(match route["outcome"].as_str()? {
        "proxy" | "udp-unsupported" => End::Node(leaf.to_owned()),
        "direct" => End::Direct,
        "strict-direct" => End::Strict,
        _ => End::Reject,
    })
}

/// The addresses a rule list tells devices apart by.
fn sources(side: &Side, into: &mut BTreeSet<IpAddr>) {
    static SOURCE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)SRC-IP(?:-CIDR6?)?\s*,\s*([0-9a-fA-F:.]+)").unwrap());
    let cfg = side.cfg;
    let written = cfg.devices.iter().filter_map(|e| {
        let address = e.cidr.trim().split('/').next()?;
        address.parse::<IpAddr>().ok()
    });
    into.extend(written.chain(cfg.managed.devices.iter().map(|d| d.address)));
    for rule in cfg.custom.iter().chain(&cfg.managed.rules) {
        let found = SOURCE.captures_iter(rule);
        into.extend(found.filter_map(|c| c[1].parse::<IpAddr>().ok()));
    }
}

/// Everything of a device that no rule singles out by destination: a name
/// and an address nobody has rules for, over TCP and UDP.
fn whole(p: &Policy, source: IpAddr) -> Vec<Option<End>> {
    let mut out = Vec::new();
    for host in ["rabbo-probe.invalid", "7.7.7.7"] {
        for udp in [false, true] {
            let ask = Ask {
                source,
                host,
                port: 443,
                udp,
            };
            out.push(end(p, &ask, Some(None)));
        }
    }
    out
}

/// Why the owner has to make this change himself. Rules for a destination
/// are not looked at, he can read them line by line (D2); one that takes a
/// whole device out directly is.
pub(super) fn concerns(
    patch: &Patch,
    old: &Side,
    new: &Side,
    devices: &Devices,
) -> Vec<&'static str> {
    let mut goes_direct = patch.mode.as_ref().is_some_and(|m| m.1 == "direct");
    let mut less_strict = false;
    for name in old.policy.groups.keys() {
        goes_direct |= direct(new.policy, name) && !direct(old.policy, name);
    }
    for item in &patch.devices {
        let was = item.before.as_ref();
        let is = item.after.as_ref();
        goes_direct |= is.is_some_and(|d| direct(new.policy, &d.policy))
            && !was.is_some_and(|d| direct(old.policy, &d.policy));
        less_strict |= was.is_some_and(|d| d.strict) && !is.is_some_and(|d| d.strict);
        less_strict |=
            was.is_some_and(|d| d.policy == REJECT) && is.is_none_or(|d| d.policy != REJECT);
    }
    // A device nobody has an entry for stands for all the others.
    let mut all = BTreeSet::from([IpAddr::from([203, 0, 113, 254])]);
    all.extend(
        devices
            .names
            .keys()
            .filter_map(|ip| ip.parse::<IpAddr>().ok()),
    );
    sources(old, &mut all);
    sources(new, &mut all);
    let edited: HashSet<String> = patch.devices.iter().map(|i| i.key()).collect();
    for source in all {
        let (was, is) = (whole(old.policy, source), whole(new.policy, source));
        let pairs = was.iter().zip(&is);
        goes_direct |= pairs
            .clone()
            .any(|(a, b)| *b == Some(End::Direct) && *a != Some(End::Direct));
        // A group standing on REJECT is a choice, and a missing target no
        // block: only what the owner's rules close counts.
        let closed = |v: &[Option<End>]| v.iter().all(|e| *e == Some(End::Reject));
        less_strict |= patch.choice.is_none()
            && !edited.contains(&source.to_string())
            && closed(&was)
            && !closed(&is);
    }
    let found = [(goes_direct, GOES_DIRECT), (less_strict, LESS_STRICT)];
    found
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
}

/// The groups traffic can reach: what the rules point at, followed through
/// the groups, and the ones the core itself uses.
fn reach(side: &Side) -> HashSet<String> {
    let mut found = HashSet::new();
    let mut open: Vec<String> = vec![SELECT.into(), AUTO.into()];
    let chains = side.policy.chains.iter();
    open.extend(chains.filter_map(|c| c["via"].as_str().map(str::to_owned)));
    if let Ok((_, rules)) = side.cfg.rules(&side.cfg.mode) {
        open.extend(rules.lines().filter_map(sends).map(str::to_owned));
    }
    while let Some(name) = open.pop() {
        if found.insert(name.clone()) {
            open.extend(members(side.policy, &name));
        }
    }
    found
}

/// Whether connections may take another way, so the change has to be kept.
pub(super) fn touches(patch: &Patch, old: &Side, new: &Side) -> bool {
    if patch.mode.is_some() || patch.rules.is_some() || !patch.devices.is_empty() {
        return true;
    }
    let (was, is) = (reach(old), reach(new));
    let groups = patch.groups.iter().map(|i| i.key());
    let choice = patch.choice.iter().map(|c| c.group.clone());
    groups
        .chain(choice)
        .any(|g| was.contains(&g) || is.contains(&g))
}

/// Where the change sends traffic: what `keep` has to find working.
pub(super) fn exits(patch: &Patch, moves: &[Move]) -> Vec<String> {
    let mut found = Vec::new();
    found.extend(patch.choice.iter().map(|c| c.after.clone()));
    if patch.mode.as_ref().is_some_and(|m| m.1 == "global") {
        found.push(SELECT.into());
    }
    let devices = patch.devices.iter().filter_map(|i| i.after.as_ref());
    found.extend(devices.map(|d| d.policy.clone()));
    let groups = patch.groups.iter().filter_map(|i| i.after.as_ref());
    found.extend(groups.map(|g| g.name.clone()));
    if let Some((old, new)) = &patch.rules {
        let lines = added(old, new);
        found.extend(lines.iter().filter_map(|l| sends(l)).map(str::to_owned));
    }
    found.extend(moves.iter().map(|m| m.to.clone()));
    let mut seen = HashSet::from([DIRECT.to_owned(), REJECT.to_owned()]);
    found.retain(|n| seen.insert(n.clone()));
    found.truncate(EXITS);
    found
}

pub(super) struct Move {
    host: String,
    source: IpAddr,
    from: String,
    to: String,
}

/// The recent connections, each asked again under both policies. Names are
/// looked up once, for both.
pub(super) async fn sample(state: &State, old: &Policy, new: &Policy) -> (usize, Vec<Move>) {
    let rows = state.book.list(true);
    let mut seen = HashSet::new();
    let rows = rows.as_array().into_iter().flatten().filter_map(|r| {
        let text = |key: &str| r[key].as_str().filter(|s| !s.is_empty());
        let row = (
            text("sourceIP")?.parse::<IpAddr>().ok()?.to_canonical(),
            text("host").or_else(|| text("destinationIP"))?.to_owned(),
            u16::try_from(r["destinationPort"].as_u64()?).ok()?,
            text("network")? == "udp",
        );
        seen.insert(row.clone()).then_some(row)
    });
    let rows: Vec<_> = rows.take(SAMPLE).collect();
    let deadline = tokio::time::Instant::now() + LOOKUPS;
    let asks: Vec<_> = rows
        .iter()
        .map(|(source, host, port, udp)| async move {
            let ask = Ask {
                source: *source,
                host,
                port: *port,
                udp: *udp,
            };
            let (mut from, mut to) = (end(old, &ask, None), end(new, &ask, None));
            if from.is_none() || to.is_none() {
                let found = tokio::time::timeout_at(deadline, old.dns.real(host, *port));
                let found = found.await.ok().and_then(Result::ok);
                let ip = found.and_then(|v| v.first().map(|a| a.ip()))?;
                from = end(old, &ask, Some(Some(ip)));
                to = end(new, &ask, Some(Some(ip)));
            }
            let (from, to) = (from?, to?);
            (from.name() != to.name()).then(|| Move {
                host: host.clone(),
                source: *source,
                from: from.name().to_owned(),
                to: to.name().to_owned(),
            })
        })
        .collect();
    let moves = stream::iter(asks)
        .buffered(16)
        .filter_map(|m| async { m })
        .collect()
        .await;
    (rows.len(), moves)
}

pub(super) fn preview(
    (sampled, moves): (usize, &[Move]),
    old: &Policy,
    new: &Policy,
    names: &Names,
    devices: &Devices,
) -> Value {
    let (was, is) = (choices(old), choices(new));
    let is: BTreeMap<_, _> = is.into_iter().filter(|((_, udp), _)| !udp).collect();
    let groups = is.iter().filter_map(|(key, to)| {
        let from = was.get(key).filter(|from| *from != to)?;
        Some(json!({"name":names.label(&key.0),"from":names.label(from),"to":names.label(to)}))
    });
    let hosts: HashSet<&str> = moves.iter().map(|m| m.host.as_str()).collect();
    let rows = moves.iter().map(|m| {
        let device = devices.name(old, m.source);
        json!({"host":clean(&m.host),"device":device.unwrap_or_else(|| m.source.to_string()),
            "from":names.label(&m.from),"to":names.label(&m.to)})
    });
    let missing = new.missing_targets.iter().map(|t| names.label(t));
    json!({"sampled":sampled,"moved":hosts.len(),"hosts":cut(rows.collect()),
        "groups":cut(groups.collect()),"missingTargets":missing.collect::<Vec<_>>()})
}
