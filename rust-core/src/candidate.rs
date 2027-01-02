//! AG1 step 2: what a configuration would change, before it takes effect.
//! `{"op":"previewCandidate"}` compiles it beside the policy in effect, asks
//! both where each given destination would go, and throws the candidate away.
//! Nothing is published, saved, downloaded or dialled. Only a rule that needs
//! an address looks one up, once for both policies, as a preview does.
use crate::{
    control::now,
    engine::{choices, State},
    policy::{Flow, Policy},
    Core,
};
use futures_util::StreamExt;
use serde_json::{json, Value};
use std::{net::IpAddr, sync::Arc, time::Duration};

/// As many as the history holds.
const FLOWS: usize = 256;
/// For all lookups together; what is not known by then has no answer.
const LOOKUPS: Duration = Duration::from_secs(4);

struct Asked<'a> {
    host: String,
    port: u16,
    item: &'a Value,
}

impl Asked<'_> {
    /// `after` holds the user and the strict mode the flow has under the
    /// candidate where they differ: the host knows its app policies, the
    /// core does not.
    fn flow(&self, after: bool) -> Flow<'_> {
        let field = |key: &str| match &self.item["after"][key] {
            v if after && !v.is_null() => v,
            _ => &self.item[key],
        };
        let text = |key: &str| field(key).as_str().unwrap_or("");
        let strict = *field("strict") == true;
        Flow {
            host: &self.host,
            port: self.port,
            udp: self.item["network"] == "udp",
            process: text("process"),
            path: text("path"),
            user: text("user"),
            strict,
            source: text("source")
                .parse::<IpAddr>()
                .ok()
                .map(|ip| (ip, 0).into()),
            in_port: None,
            kind: "TUNNEL",
            in_name: "native",
        }
    }
}

fn route(policy: &Policy, flow: &Flow, answer: Option<Option<IpAddr>>) -> Value {
    policy
        .preview(flow, answer)
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or(Value::Null)
}

impl Core {
    /// `{"config","selections"?:{group:member},"flows":[{"host","port",
    /// "network","process","path","user","source"?,"strict","after"?:{"user"?,"strict"?}}]}`.
    pub(crate) fn preview_candidate(&self, req: &Value) -> Result<Value, String> {
        let config = req.get("config").ok_or("missing configuration")?;
        let config = match config.as_str() {
            Some(text) => text.to_owned(),
            None => config.to_string(),
        };
        let none = Vec::new();
        let flows = match &req["flows"] {
            Value::Null => &none,
            v => v.as_array().ok_or("invalid flows")?,
        };
        if flows.len() > FLOWS {
            return Err("too many flows".into());
        }
        let current = self
            .state
            .policy
            .read()
            .map_err(|_| "lock unavailable")?
            .clone();
        self.inspect(async {
            let (next, missing) = self.candidate(&config, &current).await?;
            if let Some(chosen) = req["selections"].as_object() {
                for (group, member) in chosen {
                    next.groups
                        .get(group)
                        .ok_or("unknown group")?
                        .select(member.as_str().ok_or("unknown member")?)?;
                }
            }
            let asked = flows
                .iter()
                .map(|item| {
                    let host = item["host"].as_str().ok_or("invalid host")?;
                    let port = item["port"]
                        .as_u64()
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or("invalid port")?;
                    crate::wire::validate(host, port).map_err(|_| "invalid host")?;
                    let restored = current.dns.restore(host).ok().flatten();
                    Ok(Asked {
                        host: restored.as_deref().unwrap_or(host).to_owned(),
                        port,
                        item,
                    })
                })
                .collect::<Result<Vec<_>, &str>>()?;
            let deadline = tokio::time::Instant::now() + LOOKUPS;
            let (current, next) = (&*current, &next);
            let mut rows: Vec<(usize, Value)> =
                futures_util::stream::iter(asked.iter().enumerate())
                    .map(|(i, a)| async move {
                        let (before, after) = (a.flow(false), a.flow(true));
                        let mut from = route(current, &before, None);
                        let mut to = route(next, &after, None);
                        if from.is_null() || to.is_null() {
                            let found = tokio::time::timeout_at(
                                deadline,
                                current.dns.route_addresses(current, &before, None),
                            )
                            .await
                            .ok()
                            .and_then(|v| v.first().map(|a| a.ip()));
                            if let Some(ip) = found {
                                from = route(current, &before, Some(Some(ip)));
                                to = route(next, &after, Some(Some(ip)));
                            }
                        }
                        (i, json!({"from": from, "to": to}))
                    })
                    .buffer_unordered(16)
                    .collect()
                    .await;
            rows.sort_unstable_by_key(|(i, _)| *i);
            let (old, new) = (choices(current), choices(next));
            let mut groups: Vec<Value> = new
                .iter()
                .filter(|((name, udp), leaf)| {
                    !udp && old.get(&(name.clone(), false)).is_some_and(|o| o != *leaf)
                })
                .map(|((name, _), leaf)| {
                    json!({"group": name, "from": old[&(name.clone(), false)], "to": leaf})
                })
                .collect();
            groups.sort_unstable_by(|a, b| a["group"].as_str().cmp(&b["group"].as_str()));
            Ok(json!({
                "at": now(),
                "flows": rows.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
                "groups": groups,
                "missingTargets": next.missing_targets,
                "missingSources": missing,
            }))
        })
        .unwrap_or_else(|| Err("core stopping".into()))
    }

    /// The configuration compiled as an apply would, with the members its
    /// groups would have then.
    async fn candidate(
        &self,
        config: &str,
        current: &Arc<Policy>,
    ) -> Result<(Policy, Vec<String>), String> {
        let (mut next, missing) = match self.state.sources.get().and_then(|d| d.host()) {
            Some(host) => host.candidate(config, current).await?,
            None => (Policy::compile_update(config, Some(current))?, Vec::new()),
        };
        self.state.dress(&mut next, current);
        Ok((next, missing))
    }
}

impl State {
    /// Gives a compiled candidate what publishing would: the rule sets on
    /// disk and the members its groups would be on.
    pub(crate) fn dress(&self, next: &mut Policy, current: &Policy) {
        #[cfg(unix)]
        {
            next.tailnet = current.tailnet;
        }
        if let Some(home) = self.rule_home.get() {
            next.attach_rules(home);
        }
        for (name, group) in &next.groups {
            if let Some(old) = current.groups.get(name) {
                group.inherit(old, &next.subscriptions);
            }
        }
        if let Some(saved) = self.selections.get() {
            saved.show(next);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        selections::{Legacy, FILE},
        store::Store,
    };

    const LINKS: &str = "socks5://127.0.0.1:1#A\nsocks5://127.0.0.1:2#B";

    fn config(links: &str, rules: &str) -> Value {
        json!({"version": 1, "shareLinks": links, "rules": rules,
            "groups": [{"name": "pick", "type": "select", "initial": "A", "members": ["A", "B", "DIRECT"]}]})
    }
    fn ask(core: &Core, req: Value) -> Result<Value, String> {
        let mut req = req;
        req["op"] = json!("previewCandidate");
        core.control(&req.to_string())
            .map(|v| serde_json::from_str(&v).unwrap())
    }
    fn exit(v: &Value) -> (&str, &str) {
        let chain = v["candidateChain"].as_array().unwrap();
        (
            v["outcome"].as_str().unwrap(),
            chain.last().unwrap().as_str().unwrap(),
        )
    }

    #[test]
    fn a_candidate_is_previewed_and_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("rabbo-candidate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir, None).unwrap();
        let rules = "DOMAIN,direct.test,DIRECT\nMATCH,pick";
        let core = Core::start(&config(LINKS, rules).to_string()).unwrap();
        core.attach_selections_with(store.clone(), Legacy::Remove)
            .unwrap();
        core.select("pick", "B").unwrap();
        let saved = store.read(FILE).unwrap();
        let policy = Arc::as_ptr(&core.state.policy.read().unwrap());

        let flows = json!([
            {"host": "direct.test", "port": 443, "network": "tcp"},
            {"host": "other.test", "port": 443, "network": "tcp"},
            {"host": "other.test", "port": 443, "network": "tcp", "strict": true},
        ]);
        // The member chosen by hand is the candidate's too.
        let moved = ask(
            &core,
            json!({"config": config(LINKS, "DOMAIN,direct.test,B\nMATCH,pick"), "flows": flows}),
        )
        .unwrap();
        assert_eq!(exit(&moved["flows"][0]["from"]), ("direct", "DIRECT"));
        assert_eq!(exit(&moved["flows"][0]["to"]), ("proxy", "B"));
        assert_eq!(moved["flows"][1]["from"], moved["flows"][1]["to"]);
        assert_eq!(moved["groups"], json!([]));

        // Another member, and strict mode: never a direct exit.
        let switched = ask(
            &core,
            json!({"config": config(LINKS, rules), "selections": {"pick": "DIRECT"}, "flows": flows}),
        )
        .unwrap();
        assert_eq!(exit(&switched["flows"][1]["to"]), ("direct", "DIRECT"));
        assert_eq!(switched["flows"][2]["to"]["outcome"], "strict-direct");
        assert_eq!(
            switched["groups"],
            json!([{"group": "pick", "from": "B", "to": "DIRECT"}])
        );

        // An app that turns strict is judged as strict only afterwards.
        let tightened = ask(
            &core,
            json!({"config": config(LINKS, rules), "flows":
                [{"host": "direct.test", "port": 443, "network": "tcp", "strict": false, "after": {"strict": true}}]}),
        )
        .unwrap();
        assert_eq!(tightened["flows"][0]["from"]["outcome"], "direct");
        assert_eq!(tightened["flows"][0]["to"]["outcome"], "strict-direct");

        for bad in [
            json!({"config": config(LINKS, "DOMAIN,x.test,nowhere\nMATCH,pick"), "flows": []}),
            json!({"config": config(LINKS, rules), "selections": {"pick": "C"}}),
            json!({"config": config(LINKS, rules), "selections": {"none": "A"}}),
            json!({"config": config(LINKS, rules), "flows": vec![flows[0].clone(); FLOWS + 1]}),
            json!({"config": config(LINKS, rules), "flows": [{"host": "", "port": 443}]}),
            json!({}),
        ] {
            assert!(ask(&core, bad.clone()).is_err(), "{bad}");
        }

        assert_eq!(Arc::as_ptr(&core.state.policy.read().unwrap()), policy);
        assert_eq!(store.read(FILE).unwrap(), saved);
        assert_eq!(
            core.state.policy.read().unwrap().groups["pick"].selected_name(),
            "B"
        );
        drop(core);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // A subscription and a rule set the cache does not have are named, and
    // not downloaded.
    #[test]
    fn sources_without_a_cache_are_left_out_and_named() {
        use crate::sources::{testing::SERVED, Host};
        let dir = std::env::temp_dir().join(format!("rabbo-candidate-s-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = |ids: &[&str], sets: &[&str], rules: &str| {
            let subs: Vec<_> = ids
                .iter()
                .map(|s| json!({"id": s, "name": s.to_uppercase()}))
                .collect();
            let defs: Vec<_> = sets
                .iter()
                .map(|s| json!({"name": s, "url": "secret:r", "behavior": "domain", "format": "text"}))
                .collect();
            let urls: serde_json::Map<_, _> = ids
                .iter()
                .map(|s| (s.to_string(), json!(format!("https://example.com/{s}"))))
                .collect();
            let sources: serde_json::Map<_, _> = sets
                .iter()
                .map(|s| {
                    (
                        s.to_string(),
                        json!([format!("https://example.com/{s}"), "text"]),
                    )
                })
                .collect();
            json!({"version": 1, "rules": rules, "allowPartialSources": true, "sourceUrls": urls,
                "ruleSources": sources, "appProfile": {"version": 1, "subscriptions": subs, "ruleSets": defs}})
        };
        SERVED.set(Some((
            [(
                "https://example.com/a".to_owned(),
                "socks5://198.51.100.4:1080#first\n".to_owned(),
            )]
            .into(),
            Vec::new(),
        )));
        let host = Arc::new(Host::new(Store::open(&dir, None).unwrap()));
        let first = config(&["a"], &[], "MATCH,节点选择").to_string();
        let (policy, prepared) = host.prepare(&first, &|_| Ok(())).unwrap();
        let core = Core::start_policy(policy, None).unwrap();
        host.attach(&core, prepared).unwrap();
        let asked = SERVED.take().unwrap().1.len();
        SERVED.set(Some((Default::default(), Vec::new())));
        let answer = ask(
            &core,
            json!({"config": config(&["a", "b"], &["set"], "RULE-SET,set,REJECT\nMATCH,节点选择"),
                "flows": [{"host": "x.test", "port": 443, "network": "tcp"}]}),
        )
        .unwrap();
        assert_eq!(answer["missingSources"], json!(["B", "set"]));
        assert_eq!(answer["flows"][0]["to"]["outcome"], "proxy");
        assert!(SERVED.take().unwrap().1.is_empty(), "nothing was asked");
        assert!(asked > 0);
        drop(core);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
