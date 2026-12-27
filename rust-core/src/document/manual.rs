//! Editing what a host owns in a document: the manual nodes (`shareLinks`,
//! one share link per line, as the Mac and iPhone keep them) and the
//! subscriptions. Every host can call these through `ar_document`; Android is
//! the first. The core is the authority on what a line is: a line is a node
//! only if the import accepts it and the policy compiles with it, the same
//! check the running core makes (`manual_links`), so the names these
//! operations report are the names the core uses.
//!
//! Lines the operations do not touch are written back byte for byte. A link
//! whose name changes gets its `#fragment` rewritten (the `ps` of a v2rayN
//! VMess link), and every reference the profile and the rules make to the old
//! name moves with it.
use super::{apply_renames, list, text, Result, BAD};
use serde_json::{json, Value as V};
use std::collections::HashSet;

/// Names a node can never take: the core's built-in targets.
const BUILTIN: [&str; 4] = ["DIRECT", "REJECT", "REJECT-DROP", "PASS"];
/// The groups the core makes for a profile without its own.
const GROUPS: [&str; 2] = [crate::defaults::SELECT, crate::defaults::AUTO];
const MAX_LINES: usize = 8192;

/// One stored line that is a node the core runs.
struct Node {
    /// Index into the stored text's lines.
    line: usize,
    name: String,
    kind: String,
    /// The node without its name: two links that differ only in the name are
    /// the same server.
    identity: V,
}

fn identity(node: &V) -> V {
    let mut v = node.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("name");
    }
    v
}

/// What the core makes of a link line: the node, or why it is none.
enum Parsed {
    Node(V),
    Invalid,
    Unsupported,
}

fn parse(line: &str) -> Parsed {
    let Some(mut node) = crate::import::parse_link(line, false) else {
        return Parsed::Invalid;
    };
    if let Some(o) = node.as_object_mut() {
        o.remove("skip-cert-verify");
    }
    let check = json!({"version":1,"nodes":[&node],"rules":"MATCH,REJECT"});
    if crate::Core::validate(&check.to_string()).is_err() {
        return Parsed::Unsupported;
    }
    Parsed::Node(node)
}

pub(super) fn has_manual_node(links: &str) -> bool {
    links
        .lines()
        .filter(|line| is_entry(line))
        .any(|line| matches!(parse(line.trim()), Parsed::Node(_)))
}

fn is_entry(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty() && !t.starts_with('#')
}

/// The stored lines the core runs, in order. As `parse_nodes` reads them: a
/// second line with a name already used is skipped there, so it is no node.
fn nodes(links: &str) -> Vec<Node> {
    let mut names = HashSet::new();
    let mut out = Vec::new();
    for (line, raw) in links.lines().enumerate().filter(|(_, s)| is_entry(s)) {
        if let Parsed::Node(node) = parse(raw.trim()) {
            let name = text(&node["name"]).to_owned();
            if names.insert(name.clone()) {
                out.push(Node {
                    line,
                    kind: text(&node["type"]).to_owned(),
                    identity: identity(&node),
                    name,
                });
            }
        }
    }
    out
}

/// The names of the groups the profile defines, and the core's own.
fn group_names(d: &V) -> HashSet<String> {
    let mut names: HashSet<String> = GROUPS.iter().map(|s| (*s).to_owned()).collect();
    for g in list(&d["profile"]["groups"]) {
        names.insert(text(&g["name"]).to_owned());
    }
    names
}

fn reserved(name: &str, groups: &HashSet<String>) -> bool {
    BUILTIN.iter().any(|b| b.eq_ignore_ascii_case(name)) || groups.contains(name)
}

/// Why a typed name cannot be used, as the error codes hosts map to text.
fn name_problem(
    name: &str,
    groups: &HashSet<String>,
    others: &HashSet<&str>,
) -> Option<&'static str> {
    if name.is_empty() {
        Some("name-empty")
    } else if name.chars().any(char::is_control) {
        Some("name-control")
    } else if name.contains(',') {
        // A rule cannot name it: its target is the field after a comma.
        Some("name-comma")
    } else if reserved(name, groups) {
        Some("name-reserved")
    } else if others.contains(name) {
        Some("name-taken")
    } else {
        None
    }
}

/// The name written after `#` in a link; everything but unreserved characters
/// escaped, which the core's percent decoding reads back exactly.
fn fragment(name: &str) -> String {
    use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
    const KEEP: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(name, KEEP).to_string()
}

/// `line` under another name: a v2rayN VMess link's `ps`, else the fragment.
fn renamed(line: &str, name: &str) -> Result<String> {
    let line = line.trim();
    if let Some(body) = line.strip_prefix("vmess://") {
        if !body.contains(['@', '?', '#']) {
            if let Some(decoded) = crate::import::b64(body) {
                if decoded.trim_start().starts_with('{') {
                    use base64::{engine::general_purpose::STANDARD, Engine};
                    let mut v: V = serde_json::from_str(&decoded).map_err(|_| BAD)?;
                    v["ps"] = json!(name);
                    let json = serde_json::to_string(&v).map_err(|_| BAD)?;
                    return Ok(format!("vmess://{}", STANDARD.encode(json)));
                }
            }
        }
    }
    let base = line.split_once('#').map_or(line, |(b, _)| b);
    Ok(format!("{base}#{}", fragment(name)))
}

fn links(d: &V) -> &str {
    text(&d["shareLinks"])
}

fn store(d: &mut V, lines: &[String]) {
    d["shareLinks"] = json!(lines.join("\n"));
}

fn stored_lines(d: &V) -> Vec<String> {
    links(d).lines().map(str::to_owned).collect()
}

/// A pasted text's lines: one per link, or the lines a base64 block (as a
/// subscription or a v2rayN export carries them) decodes to.
fn pasted(raw: &str) -> Vec<String> {
    let body = raw.trim_start_matches('\u{feff}').trim();
    let decoded = (!body.contains("://"))
        .then(|| crate::import::b64(body))
        .flatten()
        .filter(|s| s.contains("://"));
    decoded
        .as_deref()
        .unwrap_or(body)
        .lines()
        .map(str::trim)
        .filter(|s| is_entry(s))
        .take(MAX_LINES + 1)
        .map(str::to_owned)
        .collect()
}

/// An http(s) address with a path: a subscription, never an HTTP proxy link.
fn subscription_address(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    else {
        return false;
    };
    let rest = rest.split('#').next().unwrap_or("");
    let path = rest.find(['/', '?']).map_or("", |i| &rest[i..]);
    !matches!(path, "" | "/")
}

/// `base` or `base-2`, `base-3`... whichever no one has.
fn unique(base: &str, used: &HashSet<String>, groups: &HashSet<String>) -> String {
    let free = |n: &str| !used.contains(n) && !reserved(n, groups);
    if free(base) {
        return base.to_owned();
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|n| free(n))
        .expect("an unused name")
}

/// Each pasted line, what adding it would do. `new` rows carry the line as it
/// would be stored (renamed when its name is taken); a row without a node
/// (invalid, unsupported, subscription) carries the pasted line, which the
/// host shows in its place.
fn preview(d: &V, raw: &str) -> Result<(Vec<V>, Vec<String>)> {
    let lines = pasted(raw);
    if lines.len() > MAX_LINES {
        return Err(BAD);
    }
    let existing = nodes(links(d));
    let groups = group_names(d);
    let mut used: HashSet<String> = existing.iter().map(|n| n.name.clone()).collect();
    let mut seen: Vec<V> = existing.into_iter().map(|n| n.identity).collect();
    let mut rows = Vec::new();
    let mut added = Vec::new();
    for line in lines {
        if subscription_address(&line) {
            rows.push(json!({"status":"subscription","line":line}));
            continue;
        }
        let node = match parse(&line) {
            Parsed::Invalid => {
                rows.push(json!({"status":"invalid","line":line}));
                continue;
            }
            Parsed::Unsupported => {
                let kind = line.split_once("://").map_or("", |(k, _)| k);
                rows.push(json!({"status":"unsupported","type":kind,"line":line}));
                continue;
            }
            Parsed::Node(node) => node,
        };
        let kind = text(&node["type"]).to_owned();
        let id = identity(&node);
        let named = text(&node["name"]).trim().to_owned();
        if seen.contains(&id) {
            rows.push(json!({"status":"duplicate","name":named,"type":kind}));
            continue;
        }
        let name = unique(&named, &used, &groups);
        let stored = if name == text(&node["name"]) {
            line.clone()
        } else {
            renamed(&line, &name)?
        };
        seen.push(id);
        used.insert(name.clone());
        rows.push(json!({"status":"new","name":name,"type":kind}));
        added.push(stored);
    }
    Ok((rows, added))
}

/// The line index and name of the manual node called `name`.
fn find(d: &V, name: &str) -> Result<(usize, Vec<Node>)> {
    let all = nodes(links(d));
    let at = all.iter().position(|n| n.name == name).ok_or("missing")?;
    Ok((at, all))
}

pub(super) fn manual_node(d: &V, name: &str) -> Result<V> {
    let (index, all) = find(d, name)?;
    let line = links(d).lines().nth(all[index].line).ok_or(BAD)?;
    crate::import::parse_link(line.trim(), false).ok_or(BAD)
}

/// Moves what the profile and the rules name from `old` to `new`.
pub(super) fn follow(d: &mut V, old: &str, new: &str) -> Result<()> {
    if old == new {
        return Ok(());
    }
    let moves = json!({old: new}).to_string();
    let moved = apply_renames(&d["profile"].to_string(), &moves, "")?;
    d["profile"] = moved["profile"].clone();
    let rules = text(&d["rules"])
        .lines()
        .map(|line| rule_renamed(line, old, new).unwrap_or_else(|| line.to_owned()))
        .collect::<Vec<_>>()
        .join("\n");
    d["rules"] = json!(rules);
    Ok(())
}

/// A rule line cut at its target: the part before it, the target, and the
/// options after it. The target is the field after the payload (`MATCH,T`,
/// `TYPE,payload,T[,option]`, `AND,((...)),T`); None for a blank line, a
/// comment or a line without one.
pub(super) fn rule_target(line: &str) -> Option<(String, String, Option<String>)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let kind = t.split(',').next()?.trim().to_ascii_uppercase();
    let (head, tail) = if matches!(
        kind.as_str(),
        "AND" | "OR" | "NOT" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX"
    ) {
        // Condition::line uses the final field for these expressions. Both
        // the payload and the target may contain closing parentheses.
        let (head, target) = t.rsplit_once(',')?;
        (head.to_owned(), target.to_owned())
    } else {
        let skip = if matches!(kind.as_str(), "MATCH" | "FINAL") {
            1
        } else {
            2
        };
        let mut fields = t.splitn(skip + 1, ',');
        let head = (0..skip)
            .map(|_| fields.next())
            .collect::<Option<Vec<_>>>()?
            .join(",");
        (head, fields.next()?.to_owned())
    };
    let (target, options) = tail
        .split_once(',')
        .map_or((tail.as_str(), None), |(a, b)| (a, Some(b.to_owned())));
    Some((head, target.trim().to_owned(), options))
}

/// A rule line whose target is `old`, pointed at `new`; None when it does not
/// name it.
fn rule_renamed(line: &str, old: &str, new: &str) -> Option<String> {
    let (head, target, options) = rule_target(line)?;
    if target != old {
        return None;
    }
    Some(match options {
        Some(o) => format!("{head},{new},{o}"),
        None => format!("{head},{new}"),
    })
}

/// What stops working without the node `name`: the rules that target it
/// (`type` upper-cased, `payload` the rest before the target, empty for
/// MATCH) and the chains that use it as their entry (each landing node).
fn references(d: &V, name: &str) -> V {
    let rules: Vec<V> = text(&d["rules"])
        .lines()
        .filter_map(rule_target)
        .filter(|(_, target, _)| target == name)
        .map(|(head, _, _)| {
            let (kind, payload) = head.split_once(',').unwrap_or((&head, ""));
            json!({"type":kind.trim().to_ascii_uppercase(),"payload":payload.trim()})
        })
        .collect();
    let entries: Vec<V> = list(&d["profile"]["chains"])
        .iter()
        .filter(|c| text(&c["via"]) == name && text(&c["node"]) != name)
        .map(|c| c["node"].clone())
        .collect();
    json!({"rules":rules,"entries":entries})
}

/// Puts `line` (already named `name`) where the node `old` was, after the
/// checks a typed node takes: a link the core runs, a server not already
/// listed, a name nobody else has.
fn replace(d: &mut V, old: &str, line: String) -> Result<V> {
    let (at, all) = find(d, old)?;
    let node = match parse(line.trim()) {
        Parsed::Invalid => return Err("invalid"),
        Parsed::Unsupported => return Err("unsupported"),
        Parsed::Node(node) => node,
    };
    let name = text(&node["name"]).to_owned();
    let others: HashSet<&str> = all
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != at)
        .map(|(_, n)| n.name.as_str())
        .collect();
    if name != old {
        if let Some(problem) = name_problem(&name, &group_names(d), &others) {
            return Err(problem);
        }
    }
    let id = identity(&node);
    if all
        .iter()
        .enumerate()
        .any(|(i, n)| i != at && n.identity == id)
    {
        return Err("duplicate");
    }
    let mut lines = stored_lines(d);
    lines[all[at].line] = line.trim().to_owned();
    store(d, &lines);
    follow(d, old, &name)?;
    Ok(json!({"document":d,"name":name}))
}

/// An HTTP or HTTPS address the core may fetch (`sources::
/// valid_subscription_url`, which the downloader and every host's sources
/// share), at most 8 KiB, with a host the core can dial; the URL never
/// leaves this check.
pub(super) fn check_url(url: &str) -> Result<()> {
    // The scheme's port only when none is written: `:99999` is refused.
    let (_, host, port) = crate::subscription::address(url).map_err(|_| "url")?;
    if !crate::sources::valid_subscription_url(url)
        || url.len() > 8192
        || crate::wire::validate(&host, port).is_err()
    {
        return Err("url");
    }
    Ok(())
}

fn url_host(url: &str) -> String {
    url.parse::<http::Uri>()
        .ok()
        .and_then(|u| u.host().map(|h| h.trim_matches(['[', ']']).to_owned()))
        .unwrap_or_default()
}

/// The intervals a host offers, in seconds; -1 updates only by hand.
fn interval(v: &V) -> Result<Option<i64>> {
    match v {
        V::Null => Ok(None),
        v => match v.as_i64() {
            Some(n) if n == -1 || (3600..=7 * 86400).contains(&n) => Ok(Some(n)),
            _ => Err(BAD),
        },
    }
}

/// `subscribe`: a new subscription. `extra`: "" or {"name","interval"}; a
/// blank name is the address's host (never its path or query, which can hold
/// a token).
pub(super) fn subscribe(mut d: V, raw: &str, extra: &str) -> Result<V> {
    let url = raw.trim();
    check_url(url)?;
    let options: V = if extra.is_empty() {
        json!({})
    } else {
        serde_json::from_str(extra).map_err(|_| BAD)?
    };
    if list(&d["profile"]["subscriptions"])
        .iter()
        .any(|v| d["secrets"][text(&v["id"])] == url)
    {
        return Err("duplicate");
    }
    let name = text(&options["name"]).trim();
    let name = if name.is_empty() {
        url_host(url)
    } else {
        name.to_owned()
    };
    if name.chars().any(char::is_control) {
        return Err("name-control");
    }
    if list(&d["profile"]["subscriptions"])
        .iter()
        .any(|v| text(&v["name"]) == name)
    {
        return Err("name-taken");
    }
    let every =
        interval(&options["interval"])?.unwrap_or(crate::defaults::SUBSCRIPTION_INTERVAL as i64);
    let mut random = [0; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
        .map_err(|_| BAD)?;
    let id = format!("a{:016x}", u64::from_be_bytes(random));
    d["profile"]["subscriptions"]
        .as_array_mut()
        .ok_or(BAD)?
        .push(json!({"id":id,"name":name,"interval":every}));
    d["secrets"][&id] = json!(url);
    Ok(json!({"document":d,"id":id}))
}

/// `editSubscription`: raw = the id, extra = {"name","url","interval"}; an
/// absent or empty url keeps the stored address. A new address leaves the old
/// one's cache behind: the next start downloads it.
fn edit_subscription(mut d: V, id: &str, extra: &str) -> Result<V> {
    let change: V = serde_json::from_str(extra).map_err(|_| BAD)?;
    let subs = list(&d["profile"]["subscriptions"]);
    let at = subs.iter().position(|s| s["id"] == id).ok_or("missing")?;
    let url = text(&change["url"]).trim().to_owned();
    if !url.is_empty() {
        check_url(&url)?;
        if subs
            .iter()
            .any(|s| s["id"] != id && d["secrets"][text(&s["id"])] == url.as_str())
        {
            return Err("duplicate");
        }
    }
    let name = if change["name"].is_null() {
        text(&subs[at]["name"]).to_owned()
    } else {
        text(&change["name"]).trim().to_owned()
    };
    if name.is_empty() {
        return Err("name-empty");
    }
    if name.chars().any(char::is_control) {
        return Err("name-control");
    }
    if subs
        .iter()
        .any(|s| s["id"] != id && text(&s["name"]) == name)
    {
        return Err("name-taken");
    }
    let every = interval(&change["interval"])?;
    let sub = &mut d["profile"]["subscriptions"][at];
    sub["name"] = json!(name);
    if let Some(every) = every {
        sub["interval"] = json!(every);
    }
    if !url.is_empty() {
        d["secrets"][id] = json!(url);
    }
    Ok(json!({"document":d}))
}

/// A local source and its nodes gone (an imported file's).
fn remove_local(mut d: V, id: &str) -> Result<V> {
    let local = d["profile"]["localSources"].as_array_mut().ok_or(BAD)?;
    let before = local.len();
    local.retain(|s| s["id"] != id);
    if local.len() == before {
        return Err("missing");
    }
    d["secrets"].as_object_mut().ok_or(BAD)?.remove(id);
    Ok(json!({"document":d}))
}

/// The operations of this module. All but `manualNodes` answer their
/// refusals as {"error":code}, which hosts show.
pub(super) const OPERATIONS: [&str; 9] = [
    "manualNodes",
    "previewLinks",
    "addLinks",
    "replaceLink",
    "renameNode",
    "removeNodes",
    "editSubscription",
    "removeLocalSource",
    "nodeReferences",
];

pub(super) fn operate(op: &str, mut d: V, raw: &str, extra: &str) -> Result<V> {
    match op {
        // The manual nodes the core runs, each with its stored line (the edit
        // form reads it), and the names a node cannot take.
        "manualNodes" => {
            let lines = stored_lines(&d);
            let all = nodes(links(&d));
            let entries = lines.iter().filter(|s| is_entry(s)).count();
            let mut taken: Vec<String> = group_names(&d).into_iter().collect();
            taken.extend(BUILTIN.iter().map(|s| (*s).to_owned()));
            taken.sort();
            Ok(json!({
                "nodes": all.iter().map(|n| json!({"name":n.name,"type":n.kind,"link":lines[n.line].trim()})).collect::<Vec<_>>(),
                "skipped": entries - all.len(),
                "taken": taken,
            }))
        }
        // raw: pasted text. Each line: new (with the name it gets),
        // duplicate, unsupported, invalid or subscription (an address).
        "previewLinks" => {
            preview(&d, raw).map(|(rows, added)| json!({"rows":rows,"count":added.len()}))
        }
        // raw: pasted text; the new lines join the manual nodes.
        "addLinks" => (|| {
            let (rows, added) = preview(&d, raw)?;
            if added.is_empty() {
                return Err("nodes");
            }
            let mut lines = stored_lines(&d);
            while lines.last().is_some_and(|s| s.trim().is_empty()) {
                lines.pop();
            }
            lines.extend(added);
            if lines.iter().filter(|s| is_entry(s)).count() > MAX_LINES {
                return Err(BAD);
            }
            store(&mut d, &lines);
            let names: Vec<_> = rows
                .iter()
                .filter(|r| r["status"] == "new")
                .map(|r| r["name"].clone())
                .collect();
            Ok(json!({"document":d,"added":names}))
        })(),
        // raw: the edited link, extra: the node's name now.
        "replaceLink" => replace(&mut d, extra, raw.to_owned()),
        // raw: the new name, extra: the node's name now.
        "renameNode" => (|| {
            let name = raw.trim();
            let (at, all) = find(&d, extra)?;
            if name == extra {
                return Ok(json!({"document":d,"name":name}));
            }
            let others: HashSet<&str> = all
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != at)
                .map(|(_, n)| n.name.as_str())
                .collect();
            if let Some(problem) = name_problem(name, &group_names(&d), &others) {
                return Err(problem);
            }
            let line = renamed(&stored_lines(&d)[all[at].line], name)?;
            replace(&mut d, extra, line)
        })(),
        // raw: a JSON array of names.
        "removeNodes" => (|| {
            let names: HashSet<String> = serde_json::from_str(raw).map_err(|_| BAD)?;
            let all = nodes(links(&d));
            let gone: HashSet<usize> = all
                .iter()
                .filter(|n| names.contains(&n.name))
                .map(|n| n.line)
                .collect();
            if gone.len() != names.len() {
                return Err("missing");
            }
            // A global/direct override would otherwise mask a dangling rule until the next start.
            if text(&d["rules"])
                .lines()
                .filter_map(rule_target)
                .any(|(_, name, _)| names.contains(&name))
                || list(&d["profile"]["chains"])
                    .iter()
                    .any(|c| names.contains(text(&c["via"])) && !names.contains(text(&c["node"])))
            {
                return Err("referenced");
            }
            let lines: Vec<String> = stored_lines(&d)
                .into_iter()
                .enumerate()
                .filter(|(i, _)| !gone.contains(i))
                .map(|(_, s)| s)
                .collect();
            store(&mut d, &lines);
            Ok(json!({"document":d}))
        })(),
        "editSubscription" => edit_subscription(d, raw, extra),
        "removeLocalSource" => remove_local(d, raw),
        // raw: a node's name; what its deletion breaks, nothing changed.
        "nodeReferences" => Ok(references(&d, raw)),
        _ => Err(BAD),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VLESS: &str = "vless://00000000-0000-4000-8000-000000000001@a.example:443?encryption=none&security=tls&type=tcp#Tokyo";
    const TROJAN: &str = "trojan://pw@b.example:443?sni=b.example#%E9%A6%99%E6%B8%AF";

    fn doc(links: &str) -> V {
        let mut d = super::super::current("").unwrap();
        d["shareLinks"] = json!(links);
        d
    }

    fn run(op: &str, d: &V, raw: &str, extra: &str) -> Result<V> {
        operate(op, d.clone(), raw, extra)
    }

    #[test]
    fn lists_the_nodes_the_core_runs_with_their_lines() {
        let d = doc(&format!("{VLESS}\n# note\n\nnot a link\n{TROJAN}\n{VLESS}"));
        let v = run("manualNodes", &d, "", "").unwrap();
        let names: Vec<_> = v["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["name"].clone())
            .collect();
        assert_eq!(names, vec![json!("Tokyo"), json!("香港")]);
        assert_eq!(v["nodes"][1]["link"], TROJAN);
        assert_eq!(v["nodes"][0]["type"], "vless");
        // "not a link" and the second Tokyo (the core skips a repeated name).
        assert_eq!(v["skipped"], 2);
        assert!(v["taken"].as_array().unwrap().contains(&json!("节点选择")));
    }

    #[test]
    fn preview_and_add_keep_servers_once_and_names_unique() {
        let d = doc(VLESS);
        let same_server = VLESS.replace("#Tokyo", "#Other");
        let other_server = VLESS.replace("a.example", "c.example");
        let paste = format!("{same_server}\n{other_server}\nvless://bad\nhttps://sub.example/list?token=x\nsocks5://u:p@[::1]:1080#Sock\n{TROJAN}\n{TROJAN}");
        let v = run("previewLinks", &d, &paste, "").unwrap();
        let status: Vec<_> = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["status"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            status,
            [
                "duplicate",
                "new",
                "invalid",
                "subscription",
                "new",
                "new",
                "duplicate"
            ]
        );
        // The second Tokyo is renamed so the core does not drop it.
        assert_eq!(v["rows"][1]["name"], "Tokyo-2");
        // A line that is no node is answered with the line, so the host can show it.
        assert_eq!(v["rows"][2]["line"], "vless://bad");
        assert_eq!(v["rows"][3]["line"], "https://sub.example/list?token=x");
        assert!(v["rows"][1].get("line").is_none());
        assert_eq!(v["count"], 3);
        let added = run("addLinks", &d, &paste, "").unwrap();
        assert_eq!(added["added"], json!(["Tokyo-2", "Sock", "香港"]));
        let d2 = added["document"].clone();
        let listed = run("manualNodes", &d2, "", "").unwrap();
        assert_eq!(listed["nodes"].as_array().unwrap().len(), 4);
        assert_eq!(listed["skipped"], 0);
        assert!(text(&d2["shareLinks"]).starts_with(VLESS));
        // Nothing new to add.
        assert_eq!(run("addLinks", &d2, &paste, ""), Err("nodes"));
        // A base64 block of links, as a v2rayN export.
        use base64::{engine::general_purpose::STANDARD, Engine};
        let block = STANDARD.encode(format!("{TROJAN}\n"));
        assert_eq!(
            run("previewLinks", &doc(""), &block, "").unwrap()["rows"][0]["name"],
            "香港"
        );
    }

    #[test]
    fn rename_rewrites_the_fragment_and_moves_references() {
        let mut d = doc(&format!("{VLESS}\n{TROJAN}"));
        d["profile"]["groups"] = json!([{"name":"流媒体","type":"select","members":["Tokyo","DIRECT"],"initial":"Tokyo"}]);
        d["rules"] = json!("DOMAIN-SUFFIX,a.test,Tokyo\nAND,((DOMAIN,b.test),(DST-PORT,443)),Tokyo\nIP-CIDR,1.2.3.0/24,Tokyo,no-resolve\nDOMAIN,c.test,Tokyo2\nMATCH,Tokyo");
        let v = run("renameNode", &d, "东京 01", "Tokyo").unwrap();
        assert_eq!(v["name"], "东京 01");
        let d2 = &v["document"];
        let first = text(&d2["shareLinks"]).lines().next().unwrap();
        assert!(first.ends_with("#%E4%B8%9C%E4%BA%AC%2001"));
        assert!(first.starts_with(VLESS.split('#').next().unwrap()));
        assert_eq!(text(&d2["shareLinks"]).lines().nth(1).unwrap(), TROJAN);
        assert_eq!(d2["profile"]["groups"][0]["members"][0], "东京 01");
        assert_eq!(d2["profile"]["groups"][0]["initial"], "东京 01");
        assert_eq!(
            text(&d2["rules"]),
            "DOMAIN-SUFFIX,a.test,东京 01\nAND,((DOMAIN,b.test),(DST-PORT,443)),东京 01\nIP-CIDR,1.2.3.0/24,东京 01,no-resolve\nDOMAIN,c.test,Tokyo2\nMATCH,东京 01"
        );
        let names = run("manualNodes", d2, "", "").unwrap();
        assert_eq!(names["nodes"][0]["name"], "东京 01");
        for (name, code) in [
            ("", "name-empty"),
            ("香港", "name-taken"),
            ("direct", "name-reserved"),
            ("流媒体", "name-reserved"),
            ("a,b", "name-comma"),
            ("a\nb", "name-control"),
        ] {
            assert_eq!(run("renameNode", &d, name, "Tokyo"), Err(code), "{name:?}");
        }
        assert_eq!(run("renameNode", &d, "x", "Nobody"), Err("missing"));
    }

    #[test]
    fn delete_checks_inactive_rules_and_ignores_comments() {
        let mut d = doc(&format!("{VLESS}\n# note\ninvalid"));
        d["rules"] = json!("DOMAIN,x.test,Tokyo\nMATCH,DIRECT");
        assert_eq!(
            run("removeNodes", &d, r#"["Tokyo"]"#, ""),
            Err("referenced")
        );
        d["rules"] = json!("MATCH,DIRECT");
        let removed = run("removeNodes", &d, r#"["Tokyo"]"#, "").unwrap();
        assert!(!super::super::has(&removed["document"]));
        assert_eq!(removed["document"]["shareLinks"], "# note\ninvalid");
    }

    #[test]
    fn references_list_the_rules_and_chains_a_deletion_breaks() {
        let mut d = doc(&format!("{VLESS}\n{TROJAN}"));
        d["profile"]["chains"] =
            json!([{"node":"香港","via":"Tokyo"},{"node":"Tokyo","via":"香港"}]);
        d["rules"] = json!("# DOMAIN,x.test,Tokyo\nDOMAIN-SUFFIX,a.test,Tokyo\nAND,((DOMAIN,b.test),(DST-PORT,443)),Tokyo\nIP-CIDR,1.2.3.0/24, Tokyo ,no-resolve\nRULE-SET,geosite-google,Tokyo\nDOMAIN,c.test,Tokyo2\nmatch,Tokyo");
        let v = run("nodeReferences", &d, "Tokyo", "").unwrap();
        assert_eq!(
            v["rules"],
            json!([
                {"type":"DOMAIN-SUFFIX","payload":"a.test"},
                {"type":"AND","payload":"((DOMAIN,b.test),(DST-PORT,443))"},
                {"type":"IP-CIDR","payload":"1.2.3.0/24"},
                {"type":"RULE-SET","payload":"geosite-google"},
                {"type":"MATCH","payload":""}
            ])
        );
        // The landing node's own chain goes with it; a chain it is the entry of breaks.
        assert_eq!(v["entries"], json!(["香港"]));
        let none = run("nodeReferences", &d, "Nobody", "").unwrap();
        assert_eq!(none, json!({"rules":[],"entries":[]}));
    }

    #[test]
    fn rename_keeps_a_v2rayn_vmess_link_in_its_form() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let json = r#"{"v":"2","ps":"old","add":"v.example","port":"443","id":"00000000-0000-4000-8000-000000000002","aid":"0","net":"tcp","type":"none","tls":"tls"}"#;
        let link = format!("vmess://{}", STANDARD.encode(json));
        let d = doc(&link);
        assert_eq!(
            run("manualNodes", &d, "", "").unwrap()["nodes"][0]["name"],
            "old"
        );
        let v = run("renameNode", &d, "new", "old").unwrap();
        let stored = text(&v["document"]["shareLinks"]);
        assert!(stored.starts_with("vmess://") && !stored.contains('#'));
        assert_eq!(
            run("manualNodes", &v["document"], "", "").unwrap()["nodes"][0]["name"],
            "new"
        );
    }

    #[test]
    fn replace_checks_like_a_typed_node() {
        let d = doc(&format!("{VLESS}\n{TROJAN}"));
        let edited = VLESS
            .replace("a.example:443", "a.example:8443")
            .replace("#Tokyo", "#Osaka");
        let v = run("replaceLink", &d, &edited, "Tokyo").unwrap();
        assert_eq!(v["name"], "Osaka");
        assert_eq!(
            text(&v["document"]["shareLinks"]).lines().next().unwrap(),
            edited
        );
        // Unchanged is allowed; the same server as another node is not.
        assert!(run("replaceLink", &d, VLESS, "Tokyo").is_ok());
        let clash = TROJAN.replace("#%E9%A6%99%E6%B8%AF", "#Tokyo");
        assert_eq!(run("replaceLink", &d, &clash, "香港"), Err("name-taken"));
        assert_eq!(
            run(
                "replaceLink",
                &d,
                &TROJAN.replace("#%E9%A6%99%E6%B8%AF", "#X"),
                "Tokyo"
            ),
            Err("duplicate")
        );
        assert_eq!(run("replaceLink", &d, "vless://", "Tokyo"), Err("invalid"));
        // The Rust core refuses a TLS exception in a link.
        assert_eq!(
            run(
                "replaceLink",
                &d,
                &VLESS.replace("type=tcp", "type=tcp&allowInsecure=1"),
                "Tokyo"
            ),
            Err("invalid")
        );
        let removed = run("removeNodes", &d, r#"["Tokyo"]"#, "").unwrap();
        assert_eq!(text(&removed["document"]["shareLinks"]), TROJAN);
        assert_eq!(run("removeNodes", &d, r#"["Nobody"]"#, ""), Err("missing"));
    }

    #[test]
    fn subscriptions_are_added_edited_and_their_names_kept_apart() {
        let d = doc("");
        let a = subscribe(
            d.clone(),
            "https://one.example/list?token=s",
            r#"{"name":"机场","interval":-1}"#,
        )
        .unwrap();
        let d = a["document"].clone();
        let id = a["id"].as_str().unwrap().to_owned();
        assert_eq!(d["profile"]["subscriptions"][0]["name"], "机场");
        assert_eq!(d["profile"]["subscriptions"][0]["interval"], -1);
        let b = subscribe(d.clone(), "https://two.example/x", "").unwrap();
        let d = b["document"].clone();
        assert_eq!(d["profile"]["subscriptions"][1]["name"], "two.example");
        assert_eq!(
            subscribe(d.clone(), "https://three.example/x", r#"{"name":"机场"}"#),
            Err("name-taken")
        );
        // Plain HTTP is the user's choice (a local or LAN host); anything
        // that could move the secret elsewhere is not.
        let lan = subscribe(d.clone(), "http://192.168.1.2:8080/sub?token=x", "").unwrap();
        assert_eq!(
            lan["document"]["profile"]["subscriptions"][2]["name"],
            "192.168.1.2"
        );
        assert!(subscribe(d.clone(), "http://nas.local/sub", "").is_ok());
        for bad in [
            "ftp://three.example/x",
            "http://user@three.example/x",
            "http://three.example/x#frag",
            "http:///x",
            "http://three.example:0/x",
            "http://three.example:99999/x",
            "http://three.example:/x",
            "three.example/x",
        ] {
            assert_eq!(subscribe(d.clone(), bad, ""), Err("url"), "{bad}");
        }
        assert_eq!(check_url("http://h.example/x"), Ok(()));
        assert_eq!(check_url("HTTPS://h.example/x"), Ok(()));
        assert_eq!(check_url("http://[fd00::2]/sub"), Ok(()));
        assert_eq!(check_url("http://nas.local:99999/sub"), Err("url"));
        assert_eq!(
            check_url(&format!("http://h.example/{}", "a".repeat(8192))),
            Err("url")
        );
        // Name and interval only: the address stays.
        let e = run(
            "editSubscription",
            &d,
            &id,
            r#"{"name":"主力","interval":86400}"#,
        )
        .unwrap()["document"]
            .clone();
        assert_eq!(e["profile"]["subscriptions"][0]["name"], "主力");
        assert_eq!(e["profile"]["subscriptions"][0]["interval"], 86400);
        assert_eq!(e["secrets"][&id], "https://one.example/list?token=s");
        let e = run(
            "editSubscription",
            &e,
            &id,
            r#"{"url":"https://new.example/l"}"#,
        )
        .unwrap()["document"]
            .clone();
        assert_eq!(e["secrets"][&id], "https://new.example/l");
        assert_eq!(e["profile"]["subscriptions"][0]["name"], "主力");
        let plain = run(
            "editSubscription",
            &e,
            &id,
            r#"{"url":"http://10.0.0.2/l"}"#,
        )
        .unwrap()["document"]
            .clone();
        assert_eq!(plain["secrets"][&id], "http://10.0.0.2/l");
        for (change, code) in [
            (r#"{"url":"https://two.example/x"}"#, "duplicate"),
            (r#"{"url":"ftp://x"}"#, "url"),
            (r#"{"url":"http://user:pw@new.example/l"}"#, "url"),
            (r#"{"name":" "}"#, "name-empty"),
            (r#"{"name":"two.example"}"#, "name-taken"),
        ] {
            assert_eq!(
                run("editSubscription", &e, &id, change),
                Err(code),
                "{change}"
            );
        }
        assert_eq!(
            run("editSubscription", &e, &id, r#"{"interval":5}"#),
            Err(BAD)
        );
        assert_eq!(run("editSubscription", &e, "nope", "{}"), Err("missing"));
    }

    #[test]
    fn an_imported_source_goes_with_its_nodes() {
        let item = super::super::operate("inspect", "", TROJAN, "", "", "").unwrap();
        let d = item["document"].clone();
        assert!(super::super::has(&d));
        let gone = run("removeLocalSource", &d, "android", "").unwrap()["document"].clone();
        assert!(list(&gone["profile"]["localSources"]).is_empty());
        assert!(gone["secrets"]["android"].is_null());
        assert!(!super::super::has(&gone));
        assert_eq!(
            run("removeLocalSource", &gone, "android", ""),
            Err("missing")
        );
    }
}

#[test]
fn targets_with_parentheses_follow_renames() {
    for expr in [
        "AND,((NETWORK,TCP),(DOMAIN,a.test))",
        "OR,((NETWORK,TCP),(DOMAIN,a.test))",
        "NOT,((DOMAIN,b.test))",
        "DOMAIN-REGEX,^a{1,3}$",
    ] {
        let line = format!("{expr},HK(1)");
        assert_eq!(rule_target(&line).unwrap().1, "HK(1)");
        assert_eq!(
            rule_renamed(&line, "HK(1)", "new"),
            Some(format!("{expr},new"))
        );
    }
}
