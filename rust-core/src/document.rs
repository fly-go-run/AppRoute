// Android document operations are independent of the network runtime. The
// outer store is still protected by Android Keystore. Portable backups use MIG1.
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{
    aead, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{json, Value as V};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, num::NonZeroU32};
use zeroize::Zeroizing;
mod manual;
mod source_edit;
type Result<T> = std::result::Result<T, &'static str>;
const BAD: &str = "unreadable";
const FORMAT: &str = "rabbo-configuration";
const ENCRYPTED: &str = "rabbo-configuration-encrypted";
const CARRY: [&str; 3] = ["appPolicies", "enhancedMode", "menuBarGroups"];
const LIMIT: usize = 32 << 20;
const ROUNDS: u32 = 600_000;

#[cfg(test)]
const LEGACY_RULES: &str = crate::builtin::ANDROID_OLD_RULES;
// The local-network block is the core's (`builtin.rs`), ahead of these rules.
// Older documents keep their stored text; the core drops the legacy block
// when it composes Android's rules.
fn default_rules() -> String {
    crate::builtin::ANDROID_DEFAULT_RULES.to_owned()
}

fn empty() -> V {
    json!({"version":1,"profile":{"version":1,"groups":[],"ruleSets":crate::defaults::COMPACT.sets(),
      "subscriptions":[],"localSources":[],"systemDNSDomains":[]},"secrets":{},
      "rules":default_rules()})
}

fn normalize(p: &mut V) -> Result<()> {
    if p["version"].as_u64().is_some_and(|n| n > 1) {
        return Err("newer");
    }
    if p["version"] != 1 {
        return Err(BAD);
    }
    let obj = p.as_object_mut().ok_or(BAD)?;
    for key in ["mixedPort", "tailscale"] {
        obj.remove(key);
    }
    for key in [
        "groups",
        "ruleSets",
        "subscriptions",
        "localSources",
        "systemDNSDomains",
    ] {
        if p[key].is_null() {
            p[key] = json!([])
        }
        let list = p[key].as_array_mut().ok_or(BAD)?;
        for item in list {
            if key == "systemDNSDomains" {
                item.as_str().ok_or(BAD)?;
                continue;
            }
            let o = item.as_object_mut().ok_or(BAD)?;
            o.retain(|k, v| {
                !(v.is_null()
                    || matches!(k.as_str(), "initial" | "filter" | "excludeFilter") && v == ""
                    || matches!(k.as_str(), "interval" | "tolerance") && v == 0)
            });
            if key == "groups" && item["members"].is_null() {
                item["members"] = json!([])
            }
            if (key == "ruleSets" || key == "subscriptions") && item["interval"].is_null() {
                item["interval"] = json!(if key == "ruleSets" {
                    crate::defaults::RULE_INTERVAL
                } else {
                    crate::defaults::SUBSCRIPTION_INTERVAL
                });
            }
        }
    }
    let mut ids = HashSet::new();
    for key in ["localSources", "subscriptions"] {
        for v in list(&p[key]) {
            let id = v["id"].as_str().ok_or(BAD)?;
            if !crate::policy::valid_name(id) || !ids.insert(id) {
                return Err(BAD);
            }
        }
    }
    Ok(())
}
fn list(v: &V) -> &[V] {
    v.as_array().map_or(&[], Vec::as_slice)
}
fn text(v: &V) -> &str {
    v.as_str().unwrap_or("")
}
fn current(s: &str) -> Result<V> {
    if s.is_empty() {
        return Ok(empty());
    }
    let mut d: V = serde_json::from_str(s).map_err(|_| BAD)?;
    if d["version"] != 1 || !d["rules"].is_string() {
        return Err(BAD);
    }
    normalize(&mut d["profile"])?;
    if d["secrets"].is_null() {
        d["secrets"] = json!({});
    }
    d["secrets"].as_object().ok_or(BAD)?;
    Ok(d)
}
fn has(d: &V) -> bool {
    manual::has_manual_node(text(&d["shareLinks"]))
        || !list(&d["profile"]["subscriptions"]).is_empty()
        || list(&d["profile"]["localSources"])
            .iter()
            .any(|v| !text(&d["secrets"][text(&v["id"])]).trim().is_empty())
}

fn crypt(pass: &str, salt: &[u8], rounds: u32) -> Result<(aead::LessSafeKey, Vec<u8>)> {
    if !(100_000..=10_000_000).contains(&rounds) || salt.is_empty() || salt.len() > 1024 {
        return Err(BAD);
    }
    if pass.is_empty() {
        return Err("locked");
    }
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(rounds).ok_or(BAD)?,
        salt,
        pass.as_bytes(),
        key.as_mut(),
    );
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key.as_slice()).map_err(|_| BAD)?,
    );
    let mut aad = format!("{ENCRYPTED}|1|pbkdf2-sha256|{rounds}|").into_bytes();
    aad.extend(salt);
    Ok((key, aad))
}
fn decrypt(v: &V, pass: &str) -> Result<V> {
    if v["kdf"] != "pbkdf2-sha256" {
        return Err(BAD);
    }
    let rounds = u32::try_from(v["rounds"].as_u64().ok_or(BAD)?).map_err(|_| BAD)?;
    let salt = STANDARD.decode(text(&v["salt"])).map_err(|_| BAD)?;
    let mut sealed = Zeroizing::new(STANDARD.decode(text(&v["sealed"])).map_err(|_| BAD)?);
    if sealed.len() < 28 {
        return Err(BAD);
    }
    let (key, aad) = crypt(pass, &salt, rounds)?;
    let (nonce, cipher) = sealed.split_at_mut(12);
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| BAD)?;
    let plain = key
        .open_in_place(nonce, aead::Aad::from(aad), cipher)
        .map_err(|_| "password")?;
    serde_json::from_slice(plain).map_err(|_| BAD)
}
fn policies(mut v: V) -> V {
    if let Some(p) = v.as_object_mut() {
        p.retain(|k, v| !k.is_empty() && matches!(text(v), "direct" | "proxy" | "block"));
        v
    } else {
        V::Null
    }
}
fn export(d: V, mode: &str, pass: &str, own: &str, version: &str) -> Result<V> {
    let encrypted = !pass.is_empty();
    if encrypted && pass.chars().count() < 8 {
        return Err("password");
    }
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mode = if matches!(mode, "global" | "direct") {
        mode
    } else {
        "rule"
    };
    let mut out = json!({"format":FORMAT,"version":1,"includesSecrets":encrypted,"exportedAt":now,"appVersion":format!("Android {version}"),"profile":d["profile"],"rules":d["rules"],"outboundMode":mode});
    for k in CARRY {
        if !d["carry"][k].is_null() {
            out[k] = d["carry"][k].clone();
        }
    }
    let own = policies(serde_json::from_str(own).map_err(|_| BAD)?);
    if own.is_object() {
        out["androidAppPolicies"] = own;
    }
    if !encrypted {
        return Ok(out);
    }
    out["shareLinks"] = json!(text(&d["shareLinks"]));
    let local: HashSet<_> = list(&d["profile"]["localSources"])
        .iter()
        .map(|v| text(&v["id"]))
        .collect();
    out["localSources"] = json!({});
    out["subscriptionURLs"] = json!({});
    for (k, v) in d["secrets"].as_object().ok_or(BAD)? {
        out[if local.contains(k.as_str()) {
            "localSources"
        } else {
            "subscriptionURLs"
        }][k] = v.clone();
    }
    let mut bytes = Zeroizing::new(serde_json::to_vec(&out).map_err(|_| BAD)?);
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    let rng = SystemRandom::new();
    rng.fill(&mut salt).map_err(|_| BAD)?;
    rng.fill(&mut nonce).map_err(|_| BAD)?;
    let (key, aad) = crypt(pass, &salt, ROUNDS)?;
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(aad),
        &mut *bytes,
    )
    .map_err(|_| BAD)?;
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&bytes);
    Ok(
        json!({"format":ENCRYPTED,"version":1,"rounds":ROUNDS,"kdf":"pbkdf2-sha256","salt":STANDARD.encode(salt),"sealed":STANDARD.encode(sealed)}),
    )
}
fn restore(mut file: V, d: V, pass: &str) -> Result<V> {
    if file["version"].as_u64().is_some_and(|v| v > 1) {
        return Err("newer");
    }
    if file["version"] != 1 {
        return Err(BAD);
    }
    let encrypted = file["format"] == ENCRYPTED;
    if encrypted {
        file = decrypt(&file, pass)?;
    }
    if file["format"] != FORMAT
        || file["version"] != 1
        || (file["includesSecrets"] == true) != encrypted
    {
        return Err(BAD);
    }
    let mut out = empty();
    if !file["profile"].is_null() {
        out["profile"] = file["profile"].take();
        out["rules"] = json!(crate::defaults::MATCH_GLOBAL);
    }
    normalize(&mut out["profile"])?;
    let mut skip = "";
    let mut lines = Vec::new();
    for line in text(&file["rules"]).lines() {
        let t = line.trim();
        if !skip.is_empty() {
            if t == skip {
                skip = ""
            }
            continue;
        }
        match t {
            crate::builtin::POLICY_HEADER => skip = crate::builtin::POLICY_FOOTER,
            crate::builtin::MODE_HEADER => skip = crate::builtin::MODE_FOOTER,
            _ => lines.push(line),
        }
    }
    if !skip.is_empty() {
        return Err(BAD);
    }
    for k in CARRY {
        if !file[k].is_null() {
            out["carry"][k] = file[k].clone();
        }
    }
    if encrypted {
        out["shareLinks"] = json!(text(&file["shareLinks"]));
        for k in ["subscriptionURLs", "localSources"] {
            if file[k].is_null() {
                continue;
            }
            for (id, s) in file[k].as_object().ok_or(BAD)? {
                if !s.is_string() || !out["secrets"][id].is_null() {
                    return Err(BAD);
                }
                out["secrets"][id] = s.clone();
            }
        }
    } else {
        for k in ["localSources", "subscriptions"] {
            out["profile"][k] = d["profile"][k].clone();
        }
        out["shareLinks"] = json!(text(&d["shareLinks"]));
        out["secrets"] = d["secrets"].clone();
        let mut dropped = HashSet::new();
        out["profile"]["ruleSets"]
            .as_array_mut()
            .ok_or(BAD)?
            .retain(|v| {
                if let Some(id) = text(&v["url"]).strip_prefix("secret:") {
                    if text(&d["secrets"][id]).is_empty() {
                        dropped.insert(text(&v["name"]).to_owned());
                        return false;
                    }
                }
                true
            });
        lines.retain(|line| {
            let mut fields = line.split(',').map(str::trim);
            !(fields
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("RULE-SET"))
                && dropped.contains(fields.next().unwrap_or("")))
        });
    }
    let rules = lines.join("\n");
    if !rules.trim().is_empty() {
        out["rules"] = json!(rules.trim())
    }
    let count = |s: &str| crate::import::source(s).map_or(0, |v| v.len());
    let nodes = if encrypted {
        count(text(&out["shareLinks"]))
            + list(&out["profile"]["localSources"])
                .iter()
                .map(|v| count(text(&out["secrets"][text(&v["id"])])))
                .sum::<usize>()
    } else {
        0
    };
    Ok(
        json!({"summary":{"kind":"config","nodes":nodes,"secrets":encrypted,"mode":file["outboundMode"],"subscriptions":list(&out["profile"]["subscriptions"]).len(),"groups":list(&out["profile"]["groups"]).len()},"document":out,"policies":policies(file["androidAppPolicies"].clone())}),
    )
}

// Match the Go mobile port list semantics without expanding large ranges.
// Only normalize legacy files. Standalone configuration remains strict.
pub(crate) fn local_ports(spec: &str) -> Option<String> {
    let port = |s: &str| s.trim().parse::<u16>().ok().filter(|p| *p != 0);
    let mut ranges = Vec::new();
    for item in spec.split([',', '/']) {
        if ranges.len() == 256 {
            return None;
        }
        let (a, b) = item.split_once('-').unwrap_or((item, item));
        let (a, b) = (port(a)?, port(b)?);
        ranges.push((a.min(b), a.max(b)));
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (a, b) in ranges {
        if let Some((_, hi)) = merged.last_mut() {
            if a <= hi.saturating_add(1) {
                *hi = (*hi).max(b);
                continue;
            }
        }
        merged.push((a, b));
    }
    Some(
        merged
            .into_iter()
            .map(|(a, b)| {
                if a == b {
                    a.to_string()
                } else {
                    format!("{a}-{b}")
                }
            })
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn nodes(raw: &str) -> Result<(Vec<V>, V)> {
    source_nodes(raw, false)
}

pub(crate) fn source_nodes(raw: &str, local: bool) -> Result<(Vec<V>, V)> {
    parse_nodes(raw, local, None)
}

/// The manual links the core runs. None of them may be usable: what is skipped
/// is counted, and the sources can still bring nodes (`import::config`).
pub(crate) fn manual_links(raw: &str, saved: &HashSet<String>) -> Result<(Vec<V>, V)> {
    parse_nodes(raw, false, Some(saved))
}

fn parse_nodes(raw: &str, local: bool, saved: Option<&HashSet<String>>) -> Result<(Vec<V>, V)> {
    let mut names = HashSet::new();
    let mut accepted = Vec::new();
    let (mut invalid, mut unsupported, mut duplicates) = (0, 0, 0);
    let mut push = |v: Option<V>, local_exception: bool| {
        let Some(mut v) = v else {
            invalid += 1;
            return;
        };
        let check = json!({"version":1,"nodes":[&v],"rules":"MATCH,REJECT"});
        if crate::Core::validate(&check.to_string()).is_err() {
            unsupported += 1;
        } else if !names.insert(text(&v["name"]).to_owned()) {
            duplicates += 1;
        } else {
            if local_exception {
                v["skip-cert-verify"] = json!(true);
            }
            accepted.push(v);
        }
    };
    let decoded = crate::import::b64(raw);
    let body = decoded
        .as_deref()
        .unwrap_or(raw)
        .trim_start_matches('\u{feff}')
        .trim();
    if !body.starts_with('{')
        && body
            .lines()
            .find(|s| !s.trim().is_empty() && !s.trim().starts_with('#'))
            .is_some_and(|s| s.contains("://") && !s.trim().starts_with("proxies:"))
    {
        for line in body
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .take(8193)
        {
            let mut node =
                crate::import::parse_link(line, saved.is_some_and(|set| set.contains(line)));
            let local_exception = node
                .as_mut()
                .and_then(V::as_object_mut)
                .and_then(|v| v.remove("skip-cert-verify"))
                == Some(V::Bool(true));
            push(node, local_exception);
        }
    } else {
        let mut yaml: V = serde_yaml_ng::from_str(body).map_err(|_| "nodes")?;
        let singbox = body.starts_with('{') && yaml.get("outbounds").is_some();
        for v in yaml
            .get_mut(if singbox { "outbounds" } else { "proxies" })
            .and_then(V::as_array_mut)
            .ok_or("nodes")?
            .drain(..)
            .take(8193)
        {
            if singbox {
                push(crate::import::singbox::node(v), false);
                continue;
            }
            let mut node = v;
            // Only honor an existing per-node exception from local Android
            // storage. A subscription may never opt itself out of verification.
            if local && matches!(node["type"].as_str(), Some("hysteria2" | "hy2")) {
                if let Some(spec) = node["ports"].as_str() {
                    if let Some(merged) = local_ports(spec) {
                        node["ports"] = json!(merged);
                    }
                }
            }
            let legacy_hy2 = local
                && matches!(node["type"].as_str(), Some("hysteria2" | "hy2"))
                && node["skip-cert-verify"] == true
                && node.get("caDer").is_none()
                && node.get("fingerprint").is_none();
            if legacy_hy2 {
                node.as_object_mut().unwrap().remove("skip-cert-verify");
            }
            push(crate::import::normalize_node(node), legacy_hy2);
        }
    }
    if (accepted.is_empty() && saved.is_none())
        || accepted.len() + invalid + unsupported + duplicates > 8192
    {
        return Err("nodes");
    }
    let info = json!({"kind":"nodes","nodes":accepted.len(),"invalid":invalid,"unsupported":unsupported,"duplicates":duplicates,"skipped":invalid+unsupported+duplicates});
    Ok((accepted, info))
}

fn operate(op: &str, doc: &str, raw: &str, pass: &str, extra: &str, version: &str) -> Result<V> {
    if raw.len() > LIMIT || doc.len() > LIMIT || pass.len() > 65536 {
        return Err(BAD);
    }
    if op == "analyzeClash" {
        return crate::management::analyze(raw, extra).ok_or(BAD);
    }
    if op == "parseRuleSet" {
        return crate::management::parse_rules(raw, extra, version)
            .map(|(_, def)| def)
            .ok_or(BAD);
    }
    if op == "probeRuleSet" {
        let body = crate::subscription::fetch_rule(raw).map_err(|_| BAD)?;
        let (report, _) = crate::management::parse_rules(&body, extra, version).ok_or(BAD)?;
        return Ok(report);
    }
    if op == "applyRenames" {
        return apply_renames(doc, raw, extra);
    }
    let mut d = current(doc)?;
    if matches!(op, "sourceNode" | "changeSourceNode" | "localNodeNames") {
        return Ok(source_edit::operate(op, d, raw, extra).unwrap_or_else(|e| json!({"error":e})));
    }
    if manual::OPERATIONS.contains(&op) {
        return manual::operate(op, d, raw, extra);
    }
    match op {
        "hasSources" => Ok(json!(has(&d))),
        "export" => export(d, raw, pass, extra, version),
        "inspect" => {
            if let Ok(v) = serde_json::from_str::<V>(raw) {
                if matches!(text(&v["format"]), FORMAT | ENCRYPTED) {
                    return restore(v, d, pass);
                }
            }
            let (entries, mut summary) = nodes(raw)?;
            summary["replaced"] =
                json!(crate::import::source(text(&d["secrets"]["android"])).map_or(0, |a| a.len()));
            if list(&d["profile"]["subscriptions"])
                .iter()
                .any(|v| v["id"] == "android")
            {
                return Err(BAD);
            }
            let local = d["profile"]["localSources"].as_array_mut().ok_or(BAD)?;
            if !local.iter().any(|v| v["id"] == "android") {
                local.push(json!({"id":"android","name":"Android"}));
            }
            d["secrets"]["android"] =
                json!(serde_yaml_ng::to_string(&json!({"proxies":entries})).map_err(|_| BAD)?);
            Ok(json!({"document":d,"summary":summary}))
        }
        "legacy" => {
            if pass == "auto" || pass.is_empty() && extra == "-1" {
                return Ok(json!(crate::defaults::AUTO));
            }
            if pass.is_empty() && extra.starts_with('-') {
                return Ok(json!(""));
            }
            for (idx, v) in nodes(raw)?.0.iter().enumerate() {
                let key = json!([
                    "android",
                    v["type"],
                    text(&v["server"]).to_lowercase(),
                    v["port"],
                    v["ports"],
                    v["name"]
                ])
                .to_string()
                .replace('&', "\\u0026")
                .replace('<', "\\u003c")
                .replace('>', "\\u003e");
                if pass.is_empty() && idx.to_string() == extra
                    || format!("{:x}", Sha256::digest(key)) == pass
                {
                    return Ok(json!(format!("{} · android", text(&v["name"]))));
                }
            }
            Ok(json!(""))
        }
        "subscribe" => manual::subscribe(d, raw, extra),
        "unsubscribe" => {
            let subs = d["profile"]["subscriptions"].as_array_mut().ok_or(BAD)?;
            if !subs.iter().any(|s| s["id"] == raw) {
                return Err(BAD);
            }
            subs.retain(|s| s["id"] != raw);
            for l in d["profile"]["localSources"].as_array_mut().ok_or(BAD)? {
                if let Some(a) = l["subscriptions"].as_array_mut() {
                    a.retain(|s| s != raw);
                }
            }
            d["secrets"].as_object_mut().ok_or(BAD)?.remove(raw);
            Ok(d)
        }
        _ => Err(BAD),
    }
}
/// PL2-M1 `applyRenames`: moves what a profile names to the successors of
/// renamed nodes (R1), so a restart finds them: each chain's `node` and
/// `via`, each group's members and `initial`; a member listed twice after the
/// move is listed once. `doc`: the profile (`appProfile`); `raw`: the moves,
/// `{"old":"new"}` as `{"op":"nodeRenames"}` answers; `extra`: empty, or the
/// names of the nodes that exist now, as a JSON array: then only a move from
/// a name none has to one that exists applies. Answers `{"profile",
/// "moved":{"old":"new"},"count"}`, `count` the references moved; the host
/// saves the profile when it is not 0. The macOS app's `NodeRenames.applying`
/// does the same and is pinned to this (tests/conformance/renames.json).
fn apply_renames(doc: &str, raw: &str, extra: &str) -> Result<V> {
    let mut profile: V = serde_json::from_str(doc).map_err(|_| BAD)?;
    if !profile.is_object() {
        return Err(BAD);
    }
    let mut moves: std::collections::HashMap<String, String> =
        serde_json::from_str(raw).map_err(|_| BAD)?;
    if !extra.is_empty() {
        let existing: HashSet<String> = serde_json::from_str(extra).map_err(|_| BAD)?;
        moves.retain(|from, to| !existing.contains(from) && existing.contains(to));
    }
    let mut used = std::collections::BTreeMap::new();
    let mut count = 0usize;
    let mut moved = |v: &mut V| {
        if let Some((from, to)) = v.as_str().and_then(|s| moves.get_key_value(s)) {
            used.insert(from.clone(), to.clone());
            *v = json!(to);
            count += 1;
        }
    };
    if let Some(chains) = profile.get_mut("chains").and_then(V::as_array_mut) {
        for chain in chains {
            for key in ["node", "via"] {
                if let Some(v) = chain.get_mut(key) {
                    moved(v);
                }
            }
        }
    }
    if let Some(groups) = profile.get_mut("groups").and_then(V::as_array_mut) {
        for group in groups {
            if let Some(members) = group.get_mut("members").and_then(V::as_array_mut) {
                let mut seen = HashSet::new();
                members.retain_mut(|v| {
                    moved(v);
                    seen.insert(v.clone())
                });
            }
            if let Some(v) = group.get_mut("initial") {
                moved(v);
            }
        }
    }
    Ok(json!({"profile":profile,"moved":used,"count":count}))
}

pub fn run(
    op: &str,
    doc: &str,
    raw: &str,
    pass: &str,
    extra: &str,
    version: &str,
) -> Option<String> {
    match operate(op, doc, raw, pass, extra, version) {
        Ok(v) => Some(v.to_string()),
        Err(e)
            if matches!(op, "inspect" | "subscribe") || manual::OPERATIONS[1..].contains(&op) =>
        {
            Some(json!({"error":e}).to_string())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const OLD_LAN: &str = "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n\
        IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n\
        IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n\
        IP-CIDR6,fc00::/7,DIRECT,no-resolve";

    #[test]
    fn stored_text_round_trips_and_the_core_drops_the_old_block_once() {
        use crate::builtin::{compose, Platform};
        assert_eq!(empty()["rules"], crate::builtin::ANDROID_DEFAULT_RULES);
        // An owner's own copy of the old lines, then the old built-in block.
        let owner = format!("DOMAIN,ads.test,REJECT\n{OLD_LAN}");
        let stored = format!("{owner}\n{OLD_LAN}\n{LEGACY_RULES}");
        let file = json!({"format":FORMAT,"version":1,"includesSecrets":false,
            "profile":empty()["profile"],"rules":stored});
        let restored = restore(file, empty(), "").unwrap()["document"].clone();
        assert_eq!(restored["rules"], stored.as_str());
        let saved = current(&restored.to_string()).unwrap();
        assert_eq!(saved["rules"], stored.as_str());
        let exported = export(saved, "rule", "", "{}", "test").unwrap();
        assert_eq!(exported["rules"], stored.as_str());
        let again = restore(exported, empty(), "").unwrap()["document"].clone();
        assert_eq!(again["rules"], stored.as_str());
        // Running it drops only the old built-in copy, every time the same.
        let runtime = compose(text(&again["rules"]), Platform::Android, &[]);
        assert_eq!(runtime.matches(OLD_LAN).count(), 1);
        assert!(runtime.ends_with(&format!("\n{owner}\n{LEGACY_RULES}")));
        assert_eq!(runtime, compose(&stored, Platform::Android, &[]));
    }

    #[test]
    fn old_android_profiles_get_the_core_lan_block_ahead_of_a_block() {
        use crate::policy::{Exit, Flow, Policy};
        let cfg = json!({"version":1, "appProfile":empty()["profile"],
            "shareLinks":"socks5://127.0.0.1:1#example",
            "builtinRules":{"platform":"android"},
            "rules":format!("IP-CIDR,10.8.0.0/16,REJECT,no-resolve\n{OLD_LAN}\n{LEGACY_RULES}")});
        let policy = Policy::compile(&cfg.to_string()).unwrap();
        for udp in [false, true] {
            let route = |host, port, strict| {
                policy
                    .routed(
                        &Flow {
                            host,
                            port,
                            udp,
                            strict,
                            process: "",
                            user: "",
                            path: "",
                            source: None,
                            in_port: None,
                            kind: "TUNNEL",
                            in_name: "tun",
                        },
                        None,
                    )
                    .0
            };
            for host in [
                "192.168.100.154",
                "172.31.255.254",
                "10.1.0.1",
                "fd12::1",
                "10.8.0.4",
            ] {
                assert!(matches!(route(host, 8080, false), Exit::Direct));
                // LAN1: strict apps included.
                assert!(matches!(route(host, 8080, true), Exit::Direct));
            }
            assert!(!matches!(route("172.32.0.1", 8080, false), Exit::Direct));
            // LAN DNS is no longer DIRECT by the block: the rules decide.
            assert!(matches!(route("10.8.0.4", 53, false), Exit::Reject));
        }
    }

    #[test]
    fn invalid_subscription_pages_are_rejected_without_panicking() {
        for text in [
            "<html>Login required</html>",
            "expired",
            "[]",
            "42",
            "proxies: null",
        ] {
            assert!(source_nodes(text, false).is_err());
        }
    }

    #[test]
    fn imported_ports_match_go_set_semantics() {
        assert_eq!(
            local_ports("443,442-444/448-445,65535,65535").as_deref(),
            Some("442-448,65535")
        );
        assert_eq!(local_ports("1,3,7-8,8-10").as_deref(), Some("1,3,7-10"));
        for bad in ["", "0", "1-65536", "2,,3"] {
            assert_eq!(local_ports(bad), None);
        }
    }

    #[test]
    fn backup_roundtrip_and_redaction() {
        let node = "trojan://fixture-secret@127.0.0.1:443#local";
        let raw = format!("{node}\n{node}\nbad");
        let item = operate("inspect", "", &raw, "", "", "").unwrap();
        assert_eq!(item["summary"]["skipped"], 2);
        let doc = item["document"].to_string();
        let sub = operate("subscribe", &doc, "https://test.example/token", "", "", "").unwrap();
        let d = sub["document"].clone();
        assert!(has(&d));
        assert_eq!(
            operate(
                "subscribe",
                &d.to_string(),
                "https://test.example/token",
                "",
                "",
                ""
            ),
            Err("duplicate")
        );
        let mut plain = export(d.clone(), "rule", "", "{}", "1").unwrap();
        assert!(
            !plain.to_string().contains("fixture-secret") && !plain.to_string().contains("/token")
        );
        plain["appPolicies"] = json!({"mac":"value"});
        let kept = restore(plain, d.clone(), "").unwrap();
        assert_eq!(kept["document"]["secrets"], d["secrets"]);
        let password = "password-123";
        let mut enc = export(
            kept["document"].clone(),
            "global",
            password,
            r#"{"a":"proxy"}"#,
            "1",
        )
        .unwrap();
        assert_eq!(restore(enc.clone(), empty(), ""), Err("locked"));
        assert_eq!(restore(enc.clone(), empty(), "wrong"), Err("password"));
        let opened = restore(enc.clone(), empty(), password).unwrap();
        assert_eq!(opened["document"]["carry"]["appPolicies"]["mac"], "value");
        assert_eq!(opened["policies"]["a"], "proxy");
        assert_eq!(opened["document"]["secrets"], d["secrets"]);
        enc["rounds"] = json!(600001);
        assert_eq!(restore(enc, empty(), password), Err("password"));
        let id = text(&d["profile"]["subscriptions"][0]["id"]);
        assert!(
            operate("unsubscribe", &d.to_string(), id, "", "", "").unwrap()["secrets"][id]
                .is_null()
        );
        assert_eq!(
            operate("legacy", "", node, "", "0", "").unwrap(),
            "local · android"
        );
        crate::Core::validate(&json!({"version":1,"appProfile":item["document"]["profile"],"sourceBodies":item["document"]["secrets"],"rules":item["document"]["rules"]}).to_string()).unwrap();
    }
}
