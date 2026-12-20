//! Edit only the stored provider. Keep the original maps (including transport
//! options) rather than rebuilding proxies from the fields in a host form.
use super::{has, list, manual, text, Result, BAD};
use serde_json::{json, Value as V};
use sha2::{Digest, Sha256};

const COPIES: &str = "manual-copies";
const FIELDS: &[&str] = &[
    "name",
    "server",
    "port",
    "username",
    "password",
    "uuid",
    "sni",
    "servername",
    "auth-str",
];

fn parse(body: &str) -> Result<V> {
    let root: V = serde_yaml_ng::from_str(body).map_err(|_| BAD)?;
    root["proxies"].as_array().ok_or(BAD)?;
    Ok(root)
}

fn checked(node: &V) -> Result<()> {
    let mut single = node.clone();
    // A provider's upstream only resolves inside its original provider.
    single.as_object_mut().ok_or(BAD)?.remove("dialer-proxy");
    let body = json!({"proxies":[single]}).to_string();
    super::source_nodes(&body, true).map_err(|_| "invalid")?;
    Ok(())
}

fn validate_changes(node: &mut V, fields: &V) -> Result<()> {
    for (key, value) in fields.as_object().ok_or(BAD)? {
        let v = value.as_str().ok_or(BAD)?;
        if !FIELDS.contains(&key.as_str()) || node.get(key).is_none() || v.contains('\0') {
            return Err(BAD);
        }
        if key == "port" {
            node[key] = json!(v
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or("port")?);
        } else if node[key].is_string() {
            let v = if matches!(key.as_str(), "name" | "server") {
                v.trim()
            } else {
                v
            };
            if key == "server"
                && (v.is_empty() || v.contains(char::is_whitespace) || v.contains(['/', '@']))
            {
                return Err("server");
            }
            node[key] = json!(v);
        } else {
            return Err(BAD);
        }
    }
    checked(node)
}

fn used(d: &V, target: &str) -> bool {
    list(&d["profile"]["groups"])
        .iter()
        .any(|g| g["initial"] == target || list(&g["members"]).iter().any(|m| m == target))
        || list(&d["profile"]["chains"])
            .iter()
            .any(|c| c["via"] == target || c["node"] == target)
        || list(&d["carry"]["appPolicies"])
            .iter()
            .any(|p| p["action"]["proxy"]["target"] == target)
        || text(&d["rules"])
            .lines()
            .filter_map(manual::rule_target)
            .any(|(_, t, _)| t == target)
}

pub(super) fn operate(op: &str, mut d: V, raw: &str, extra: &str) -> Result<V> {
    let locals = list(&d["profile"]["localSources"]);
    if op == "localNodeNames" {
        let mut names = Vec::new();
        for source in locals {
            let id = text(&source["id"]);
            if let Ok(root) = parse(text(&d["secrets"][id])) {
                for n in list(&root["proxies"]) {
                    if let Some(name) = n["name"].as_str() {
                        names.push(format!("{name} · {id}"));
                    }
                }
            }
        }
        return Ok(json!(names));
    }
    let request: V = serde_json::from_str(raw).map_err(|_| BAD)?;
    let target = request["target"].as_str().ok_or(BAD)?;
    let id = text(&request["id"]);
    let local = locals.iter().find(|l| l["id"] == id);
    let original = if id.is_empty() {
        target
    } else {
        target.strip_suffix(&format!(" · {id}")).ok_or("missing")?
    };
    let mut root = V::Null;
    let mut index = 0;
    let mut node = if id.is_empty() {
        manual::manual_node(&d, target)?
    } else if local.is_some() {
        root = parse(text(&d["secrets"][id]))?;
        let mut matches = list(&root["proxies"])
            .iter()
            .enumerate()
            .filter(|(_, n)| n["name"] == original);
        let (at, n) = matches.next().ok_or("missing")?;
        if matches.next().is_some() {
            return Err("duplicate");
        }
        index = at;
        n.clone()
    } else {
        if !list(&d["profile"]["subscriptions"])
            .iter()
            .any(|s| s["id"] == id)
        {
            return Err("missing");
        }
        let n: V = serde_json::from_str(extra).map_err(|_| "offline")?;
        if n["name"] != original {
            return Err("missing");
        }
        n
    };
    let revision = format!("{:x}", Sha256::digest(node.to_string()));
    if op == "sourceNode" {
        let mut fields = json!({});
        for &key in FIELDS {
            if node[key].is_string() {
                fields[key] = node[key].clone();
            } else if key == "port" && node[key].is_number() {
                fields[key] = json!(node[key].to_string());
            }
        }
        return Ok(
            json!({"fields":fields,"kind":node["type"],"revision":revision,
            "editable":checked(&node).is_ok() && !fields["server"].is_null() && !fields["port"].is_null()}),
        );
    }
    if request["revision"] != revision {
        return Err("stale");
    }
    let action = text(&request["action"]);
    let copy = action == "copy";
    let delete = action == "delete";
    if !copy && local.is_none() {
        return Err("readonly");
    }
    let dest = if copy { COPIES } else { id };
    if copy {
        if node.get("dialer-proxy").is_some() {
            return Err("upstream");
        }
        let existing = locals.iter().find(|l| l["id"] == COPIES);
        if let Some(l) = existing {
            if l["name"] != "手动副本" {
                return Err("duplicate");
            }
            root = parse(text(&d["secrets"][COPIES]))?;
        } else {
            if d["secrets"].get(COPIES).is_some()
                || list(&d["profile"]["subscriptions"])
                    .iter()
                    .any(|s| s["id"] == COPIES)
            {
                return Err("duplicate");
            }
            d["profile"]["localSources"]
                .as_array_mut()
                .ok_or(BAD)?
                .push(json!({"id":COPIES,"name":"手动副本"}));
            root = json!({"proxies":[]});
        }
    }
    let entries = root["proxies"].as_array_mut().ok_or(BAD)?;
    if delete {
        if used(&d, target) || entries.iter().any(|n| n["dialer-proxy"] == original) {
            return Err("referenced");
        }
        entries.remove(index);
        if entries.is_empty() {
            let source = list(&d["profile"]["localSources"])
                .iter()
                .find(|l| l["id"] == id)
                .ok_or(BAD)?;
            if source["rules"] == true
                || ["groups", "ruleSets", "subscriptions"]
                    .iter()
                    .any(|k| !list(&source[k]).is_empty())
            {
                return Err("lastSource");
            }
            d["profile"]["localSources"]
                .as_array_mut()
                .ok_or(BAD)?
                .retain(|s| s["id"] != id);
            d["secrets"].as_object_mut().ok_or(BAD)?.remove(id);
            if !has(&d) {
                return Err("lastSource");
            }
            return Ok(json!({"document":d}));
        }
    } else {
        if !matches!(action, "edit" | "rename" | "copy") {
            return Err(BAD);
        }
        if action == "rename"
            && request["fields"]
                .as_object()
                .is_none_or(|o| o.len() != 1 || !o.contains_key("name"))
        {
            return Err(BAD);
        }
        validate_changes(&mut node, &request["fields"])?;
        let name = text(&node["name"]).to_owned();
        let new = format!("{name} · {dest}");
        if !crate::policy::valid_name(&name) {
            return Err("name");
        }
        if entries
            .iter()
            .enumerate()
            .any(|(i, n)| (copy || i != index) && n["name"] == name)
            || list(&d["profile"]["groups"])
                .iter()
                .any(|g| g["name"] == new)
            || manual::manual_node(&d, &new).is_ok()
        {
            return Err("duplicate");
        }
        if copy {
            if entries.len() >= 8192 {
                return Err("invalid");
            }
            entries.push(node);
        } else {
            entries[index] = node;
            if name != original {
                for other in entries {
                    if other["dialer-proxy"] == original {
                        other["dialer-proxy"] = json!(name);
                    }
                }
                manual::follow(&mut d, target, &new)?;
                // MIG1 backups from macOS carry per-app policies even while edited on Android.
                if let Some(policies) = d
                    .pointer_mut("/carry/appPolicies")
                    .and_then(V::as_array_mut)
                {
                    for p in policies {
                        if p["action"]["proxy"]["target"] == target {
                            p["action"]["proxy"]["target"] = json!(new);
                        }
                    }
                }
            }
        }
    }
    let body = serde_yaml_ng::to_string(&root).map_err(|_| BAD)?;
    if body.len() > 8 << 20 {
        return Err("invalid");
    }
    d["secrets"][dest] = json!(body);
    Ok(json!({"document":d}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn doc() -> V {
        let body=json!({"proxies":[
            {"name":"HK","type":"socks5","server":"a.test","port":443,"username":"one","password":"old","tfo":true},
            {"name":"JP","type":"socks5","server":"b.test","port":1080}]}).to_string();
        json!({"version":1,"rules":"DOMAIN,a,HK · f,no-resolve\nMATCH,HK · g","profile":{"version":1,
            "localSources":[{"id":"f","name":"F"},{"id":"g","name":"G"}],"subscriptions":[{"id":"s","name":"S"}],
            "groups":[{"name":"A","members":["HK · f","HK · g"],"initial":"HK · f"}],
            "chains":[{"node":"JP · f","via":"HK · f"}]},"secrets":{"f":body,"g":body,"s":"https://s.test"}})
    }
    fn change(d: &V, action: &str, target: &str, fields: V, extra: &str) -> V {
        let mut req = json!({"action":action,"target":target,"id":target.rsplit_once(" · ").map(|p|p.1).unwrap_or(""),"fields":fields});
        let view = operate("sourceNode", d.clone(), &req.to_string(), extra).unwrap();
        req["revision"] = view["revision"].clone();
        req
    }
    fn save(d: &V, req: &V, extra: &str) -> Result<V> {
        Ok(operate("changeSourceNode", d.clone(), &req.to_string(), extra)?["document"].take())
    }
    #[test]
    fn edit_round_trip_is_isolated_and_follows_references() {
        let d = doc();
        let req = change(
            &d,
            "edit",
            "HK · f",
            json!({"name":"SG","password":"new","server":"c.test","port":"444"}),
            "",
        );
        let saved = save(&d, &req, "").unwrap();
        assert_eq!(saved["secrets"]["g"], d["secrets"]["g"]);
        let root = parse(text(&saved["secrets"]["f"])).unwrap();
        assert_eq!(
            root["proxies"][1],
            parse(text(&d["secrets"]["f"])).unwrap()["proxies"][1]
        );
        assert_eq!(
            root["proxies"][0],
            json!({"type":"socks5","server":"c.test","port":444,"username":"one","password":"new","name":"SG","tfo":true})
        );
        assert_eq!(
            saved["profile"]["groups"][0],
            json!({"name":"A","initial":"SG · f","members":["SG · f","HK · g"]})
        );
        assert_eq!(saved["profile"]["chains"][0]["via"], "SG · f");
        assert_eq!(saved["rules"], "DOMAIN,a,SG · f,no-resolve\nMATCH,HK · g");
        assert_eq!(
            crate::import::source(text(&saved["secrets"]["f"]))
                .unwrap()
                .len(),
            2
        );
    }
    #[test]
    fn refuse_conflicts_stale_and_referenced_deletion() {
        let d = doc();
        for (action, fields, problem) in [
            ("delete", json!({}), "referenced"),
            ("rename", json!({"name":"JP"}), "duplicate"),
            ("edit", json!({"port":"65536"}), "port"),
            ("edit", json!({"server":" "}), "server"),
        ] {
            assert_eq!(
                save(&d, &change(&d, action, "HK · f", fields, ""), ""),
                Err(problem)
            );
        }
        let edit = change(&d, "edit", "JP · g", json!({"port":"444"}), "");
        let updated = save(&d, &edit, "").unwrap();
        assert_eq!(save(&updated, &edit, ""), Err("stale"));
        let deleted = save(&d, &change(&d, "delete", "JP · g", json!({}), ""), "").unwrap();
        assert_eq!(
            list(&parse(text(&deleted["secrets"]["g"])).unwrap()["proxies"]).len(),
            1
        );
    }
    #[test]
    fn imported_upstream_and_portable_mac_policy_follow_rename() {
        let mut d = doc();
        let mut body = parse(text(&d["secrets"]["f"])).unwrap();
        body["proxies"][1]["dialer-proxy"] = json!("HK");
        d["secrets"]["f"] = json!(body.to_string());
        d["carry"]["appPolicies"] = json!([{"action":{"proxy":{"target":"HK · f"}},"strict":true}]);
        let rename = change(&d, "rename", "HK · f", json!({"name":"入口 A"}), "");
        let saved = save(&d, &rename, "").unwrap();
        let root = parse(text(&saved["secrets"]["f"])).unwrap();
        assert_eq!(root["proxies"][1]["dialer-proxy"], "入口 A");
        assert_eq!(
            saved["carry"]["appPolicies"][0]["action"]["proxy"]["target"],
            "入口 A · f"
        );
        assert_eq!(saved["carry"]["appPolicies"][0]["strict"], true);
        let copy = change(&saved, "copy", "JP · f", json!({"name":"备用"}), "");
        assert_eq!(save(&saved, &copy, ""), Err("upstream"));
    }

    #[test]
    fn manual_copy_keeps_the_link_and_transport() {
        let mut d = doc();
        d["shareLinks"] =
            json!("trojan://pw@tr.example:443?type=ws&path=%2Ft&sni=tr.example&fp=chrome#Trojan");
        let copy = change(&d, "copy", "Trojan", json!({"name":"Backup"}), "");
        let saved = save(&d, &copy, "").unwrap();
        assert_eq!(saved["shareLinks"], d["shareLinks"]);
        let proxy = parse(text(&saved["secrets"][COPIES])).unwrap();
        assert_eq!(proxy["proxies"][0]["ws-opts"]["path"], "/t");
        let delete = change(&saved, "delete", "Backup · manual-copies", json!({}), "");
        assert_eq!(save(&saved, &delete, "").unwrap(), d);
    }

    #[test]
    fn subscription_copy_is_independent_and_editable() {
        let d = doc();
        let extra = r#"{"type":"socks5","name":"HK","server":"a.test","port":1080}"#;
        let mut req = change(&d, "edit", "HK · s", json!({"name":"副本"}), extra);
        assert_eq!(save(&d, &req, extra), Err("readonly"));
        req["action"] = json!("copy");
        let mut copied = save(&d, &req, extra).unwrap();
        assert_eq!(copied["secrets"]["s"], d["secrets"]["s"]);
        copied["profile"]["subscriptions"] = json!([]);
        let edit = change(
            &copied,
            "edit",
            "副本 · manual-copies",
            json!({"server":"b.test"}),
            "",
        );
        let saved = save(&copied, &edit, "").unwrap();
        assert_eq!(
            parse(text(&saved["secrets"][COPIES])).unwrap()["proxies"][0]["server"],
            "b.test"
        );
    }
}
