pub(crate) mod diagnose;
use crate::Core;
use serde_json::{json, Value};

pub fn analyze(yaml: &str, id: &str) -> Option<Value> {
    if !crate::policy::valid_name(id) || yaml.len() > 8 << 20 {
        return None;
    }
    let mut cfg: Value = serde_yaml_ng::from_str(yaml).ok()?;
    // analyzeClash returns only nodes, groups and rules to the app. Never
    // apply the exporting app's listener, credentials or resolver settings.
    for field in ["dns", "external-controller", "secret"] {
        cfg.as_object_mut()?.remove(field);
    }
    if cfg["rules"].is_null() {
        cfg.as_object_mut()?.insert("rules".into(), json!([]));
    }
    let mut cfg = crate::import::clash(&serde_yaml_ng::to_string(&cfg).ok()?).ok()?;
    if !cfg["ruleSets"].as_object()?.is_empty() {
        return None;
    }
    let mut renamed = json!({});
    let nodes = cfg["nodes"]
        .as_array()?
        .iter()
        .map(|n| {
            let name = n["name"].as_str()?;
            renamed[name] = json!(format!("{name} · {id}"));
            Some(json!({"name":name,"type":n["type"],"server":n["server"]}))
        })
        .collect::<Option<Vec<_>>>()?;
    let body = serde_yaml_ng::to_string(&json!({"proxies":cfg["nodes"]})).ok()?;
    let mut groups = cfg["groups"].take();
    let mut probe = false;
    for g in groups.as_array_mut()? {
        let obj = g.as_object_mut()?;
        probe |= obj.remove("url").is_some();
        for name in obj.get_mut("members")?.as_array_mut()? {
            if let Some(v) = renamed.get(name.as_str()?) {
                *name = v.clone();
            }
        }
        if let Some(name) = obj.get_mut("initial") {
            if let Some(v) = renamed.get(name.as_str()?) {
                *name = v.clone();
            }
        }
    }
    let mut has_match = false;
    let mut rules = Vec::new();
    for line in cfg["rules"].as_str()?.lines() {
        let mut fields = line.split(',').map(str::trim).collect::<Vec<_>>();
        has_match |= fields
            .first()
            .is_some_and(|s| s.eq_ignore_ascii_case("MATCH"));
        let idx = fields
            .len()
            .checked_sub(if fields.last() == Some(&"no-resolve") {
                2
            } else {
                1
            })?;
        if let Some(v) = renamed.get(fields[idx]) {
            fields[idx] = v.as_str()?;
        }
        rules.push(fields.join(","));
    }
    let check = json!({"version":1,"sourceBodies":{(id):body},"appProfile":{"version":1,"groups":groups},"rules":rules.join("\n")});
    Core::validate(&check.to_string()).ok()?;
    Some(
        json!({"localYAML":body,"nodes":nodes,"groups":groups,"renamed":renamed,"hasMatch":has_match,"rules":rules,"probeOptions":probe}),
    )
}

mod mrs;

fn list_line(line: &str) -> Option<String> {
    let mut fields = line.split(',').map(str::trim);
    let kind = fields.next()?.to_ascii_uppercase();
    let kind = match kind.as_str() {
        "DEST-PORT" => "DST-PORT",
        k @ ("DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "IP-CIDR"
        | "IP-CIDR6" | "PROCESS-NAME" | "DST-PORT") => k,
        _ => return None,
    };
    let payload = fields.next().filter(|v| !v.is_empty())?;
    let mut entry = format!("{kind},{payload}");
    if kind.starts_with("IP-") && fields.any(|v| v.eq_ignore_ascii_case("no-resolve")) {
        entry.push_str(",no-resolve");
    }
    Some(entry)
}

pub fn parse_rules(body: &str, behavior: &str, format: &str) -> Option<(Value, Value)> {
    let (report, def) = rule_definition(body, behavior, format)?;
    crate::rules::Set::compile_inline(&def)?;
    Some((report, serde_json::to_value(def).ok()?))
}

pub(crate) fn rule_definition(
    body: &str,
    behavior: &str,
    format: &str,
) -> Option<(Value, crate::rules::Definition)> {
    if format == "mrs" || (format.is_empty() && body.starts_with("mrs:")) {
        let (kind, lines) = mrs::decode(body)?;
        if !behavior.is_empty() && kind != behavior {
            return None;
        }
        return Some((
            json!({"behavior":kind,"format":"mrs","entries":lines.len(),"skipped":0}),
            crate::rules::Definition::inline(kind, lines),
        ));
    }
    let yaml = match format {
        "" => body.trim_start().starts_with("payload:"),
        "yaml" => true,
        "text" | "list" => false,
        _ => return None,
    };
    let mut lines: Vec<String> = if yaml {
        let mut doc: Value = serde_yaml_ng::from_str(body).ok()?;
        serde_json::from_value(doc["payload"].take()).ok()?
    } else {
        body.lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .map(str::to_owned)
            .collect()
    };
    let mut skipped = 0;
    let mut inferred = behavior;
    if format == "list" {
        if !matches!(behavior, "" | "classical") {
            return None;
        }
        inferred = "classical";
        lines.retain(|s| !s.starts_with(';') && !s.starts_with("//"));
        let count = lines.len();
        lines = lines.iter().filter_map(|s| list_line(s)).collect();
        skipped = count - lines.len();
    }
    if inferred.is_empty() {
        let first = lines.first()?;
        inferred = if first.contains(',') {
            "classical"
        } else if first.contains('/') {
            "ipcidr"
        } else {
            "domain"
        };
    }
    Some((
        json!({"behavior":inferred,"format":if yaml{"yaml"}else if format=="list" {"list"} else {"text"},"entries":lines.len(),"skipped":skipped}),
        crate::rules::Definition::inline(inferred, lines),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn import_and_rule_preview() {
        let controls="dns: {enable: true}\nexternal-controller: 127.0.0.1:9090\nsecret: ignored\nproxies: [{name: local, type: socks5, server: localhost, port: 1080}]\nrules: ['MATCH,local']";
        assert!(!analyze(controls, "mobile")
            .unwrap()
            .to_string()
            .contains("ignored"));
        assert!(Core::validate(controls).is_err());
        let (report,def)=parse_rules("// test\nDOMAIN,host.test,DIRECT\nIP-CIDR,10.0.0.0/8,REJECT,no-resolve\nUNSUPPORTED,bad", "", "list").unwrap();
        assert_eq!(report["skipped"], 1);
        assert_eq!(
            def["payload"],
            json!(["DOMAIN,host.test", "IP-CIDR,10.0.0.0/8,no-resolve"])
        );
        let analysis=analyze("proxies: [{name: local, type: socks5, server: 127.0.0.1, port: 1080}]\nrules: ['MATCH,local']","mobile").unwrap();
        assert_eq!(analysis["rules"][0], "MATCH,local · mobile");
        assert_eq!(
            parse_rules("# fixture\n10.0.0.0/8", "", "").unwrap().0["behavior"],
            "ipcidr"
        );
        assert_eq!(
            parse_rules("payload: ['+.sample.test']", "", "yaml")
                .unwrap()
                .0["entries"],
            1
        );
        assert!(parse_rules("not-an-ip", "ipcidr", "text").is_none());
    }
}
