// Import only supported semantics. Imported groups and rules never bypass the
// same validation as hand-written configurations. No URLs are fetched here.
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

fn decode(s: &str) -> Option<String> {
    percent_decode_str(s)
        .decode_utf8()
        .ok()
        .map(|s| s.into_owned())
}
pub(crate) fn b64(s: &str) -> Option<String> {
    let text = s.split_whitespace().collect::<String>();
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode(&text).ok().and_then(|b| String::from_utf8(b).ok()))
}
fn endpoint(s: &str) -> Option<(&str, u16)> {
    let (host, port) = s.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some((host, port.parse().ok()?))
}
fn browser_preset(hint: &str) -> bool {
    matches!(
        hint.to_ascii_lowercase().as_str(),
        "chrome" | "safari" | "firefox" | "ios" | "android" | "edge" | "random" | "qq" | "360"
    )
}

pub(crate) fn link(s: &str) -> Option<Value> {
    parse_link(s, false)
}

// Only an exact match in the pre-upgrade local snapshot may carry forward
// a per-link TLS exception. Subscriptions always use the strict entry point.
pub(crate) fn parse_link(s: &str, saved: bool) -> Option<Value> {
    let (kind, rest) = s.split_once("://")?;
    let https = kind == "https";
    let kind = match kind {
        "https" => "http",
        "hy2" => "hysteria2",
        "socks" => "socks5",
        other => other,
    };
    let mut hy = json!({});
    let mut relay_mode = None;
    let mut congestion = None;
    let (rest, label) = rest.split_once('#').unwrap_or((rest, ""));
    let (raw, params) = rest.split_once('?').unwrap_or((rest, ""));
    let shadowrocket;
    let mut remarks = None;
    let mut method = None;
    let raw = if matches!(kind, "vless" | "vmess") && !raw.contains('@') {
        shadowrocket = b64(raw)?;
        if kind == "vmess" && shadowrocket.trim_start().starts_with('{') {
            return params.is_empty().then(|| vmess_link(raw)).flatten();
        }
        let (cipher, authority) = shadowrocket.split_once(':')?;
        if !authority.contains('@') || (kind == "vless" && cipher != "none") {
            return None;
        }
        method = Some(cipher);
        authority
    } else {
        raw
    };
    let mut keys = HashSet::new();
    let mut flow = None;
    let mut cipher = method.unwrap_or("auto").to_owned();
    let mut encoding = None;
    let mut reality = false;
    let mut spider = false;
    let mut local_exception = false;
    let mut certificate_pin = None;
    let mut public = None;
    let mut sid = None;
    let mut sni = None;
    let mut alpn = None;
    let mut grpc = false;
    let mut service = None;
    let mut websocket = false;
    let mut xhttp = false;
    let mut xmode = None;
    let mut ws = json!({});
    let mut tls = kind == "trojan" || https;
    for field in params.split('&').filter(|v| !v.is_empty()) {
        let (k, v) = field.split_once('=')?;
        if !keys.insert(k) {
            return None;
        }
        let value = decode(v)?;
        match (k, value.as_str()) {
            ("remarks", _) => remarks = Some(value),
            ("tls", "1" | "true") if matches!(kind, "http" | "socks5") => tls = true,
            ("pcs" | "hpkp", _)
                if matches!(
                    kind,
                    "vmess" | "vless" | "trojan" | "http" | "socks5" | "tuic"
                ) && certificate_pin.is_none() =>
            {
                certificate_pin = Some(value)
            }
            ("tfo", "0" | "1" | "false" | "true") => {}
            ("up" | "down" | "upmbps" | "downmbps", _)
                if kind == "hysteria2" && bandwidth(&value) => {}
            ("reduce_rtt" | "reduce-rtt" | "zero-rtt-handshake", "1" | "true")
                if kind == "tuic" => {}
            // The Mac Go importer uses hpkp for a SHA-256 certificate pin.
            // Keep the pin mandatory through the existing AnyTLS verifier.
            ("hpkp", _) if kind == "anytls" => certificate_pin = Some(value),
            ("pinSHA256" | "hpkp", _) if kind == "hysteria2" && certificate_pin.is_none() => {
                certificate_pin = Some(value)
            }
            ("obfs" | "obfs-password", _) if kind == "hysteria2" => hy[k] = json!(value),
            ("mport" | "ports", _) if kind == "hysteria2" && hy["ports"].is_null() => {
                hy["ports"] = json!(value)
            }
            ("hop-interval", _) if kind == "hysteria2" => {
                hy[k] = json!(value.parse::<u64>().ok()?)
            }
            ("udp_relay_mode" | "udp-relay-mode", _) if kind == "tuic" && relay_mode.is_none() => {
                relay_mode = Some(value)
            }
            (
                "congestion_control"
                | "congestion-control"
                | "congestion_controller"
                | "congestion-controller",
                _,
            ) if kind == "tuic" && congestion.is_none() => congestion = Some(value),
            (
                "allow_insecure" | "allow-insecure" | "reduce_rtt" | "reduce-rtt"
                | "zero-rtt-handshake",
                "0" | "false",
            ) if kind == "tuic" => {}
            ("encryption", _) if kind == "vmess" && method.is_none() => cipher = value,
            ("aid" | "alterId", "0" | "") if kind == "vmess" => {}
            ("headerType", "none" | "") if matches!(kind, "vmess" | "vless" | "trojan") => {}
            // These are client preferences, never TLS verification exceptions.
            ("fp", hint)
                if matches!(kind, "vless" | "vmess" | "trojan")
                    && (hint.is_empty() || browser_preset(hint)) => {}
            ("spx", path)
                if kind == "vless"
                    && (path.is_empty() || path.starts_with('/'))
                    && path.len() <= 2048
                    && !path.chars().any(char::is_control) =>
            {
                spider = true
            }
            ("insecure", "1" | "true") if kind == "hysteria2" || (saved && kind == "anytls") => {
                local_exception = true
            }
            ("insecure", "0" | "false") if matches!(kind, "anytls" | "tuic" | "hysteria2") => {}
            ("alpn", _)
                if matches!(
                    kind,
                    "vless" | "vmess" | "trojan" | "anytls" | "hysteria2" | "tuic"
                ) =>
            {
                alpn = Some(json!(value.split(',').collect::<Vec<_>>()))
            }
            ("security", "reality") if kind == "vless" => {
                reality = true;
                tls = true;
            }
            ("flow", "xtls-rprx-vision") if kind == "vless" => flow = Some(value),
            ("packetEncoding" | "packet-encoding", _)
                if matches!(kind, "vless" | "vmess") && encoding.is_none() =>
            {
                encoding = Some(value)
            }
            ("pbk", _) => public = Some(value),
            ("sid", _) => sid = Some(value),
            ("sni" | "peer", _) if sni.is_none() => sni = Some(value),
            ("type", "grpc") if matches!(kind, "vless" | "vmess" | "trojan") => grpc = true,
            ("serviceName", _) => service = Some(value),
            ("mode", "gun") if params.split('&').any(|p| p == "type=grpc") => {}
            ("type", "ws") if matches!(kind, "trojan" | "vless" | "vmess") => websocket = true,
            ("type", "xhttp") if kind == "vless" => xhttp = true,
            ("mode", _) if kind == "vless" => xmode = Some(value),
            ("path", _) => ws["path"] = json!(value),
            ("host", _) => ws["headers"] = json!({"Host":value}),
            ("ed", _) => ws["max-early-data"] = json!(value.parse::<u16>().ok()?),
            ("eh", _) => ws["early-data-header-name"] = json!(value),
            ("type", "tcp" | "raw")
            | ("encryption", "none")
            | ("allowInsecure", "0" | "false")
            | ("flow", "") => {}
            ("security", "tls") if matches!(kind, "vless" | "vmess" | "trojan" | "anytls") => {
                tls = true
            }
            ("security", "none") if matches!(kind, "vless" | "vmess") => tls = false,
            _ => return None,
        }
    }
    let raw = raw.strip_suffix('/').unwrap_or(raw);
    let legacy;
    let raw = if kind == "ss" && !raw.contains('@') {
        legacy = b64(raw)?;
        &legacy
    } else {
        raw
    };
    let (credentials, address) = raw.rsplit_once('@').unwrap_or(("", raw));
    let default_port = https || matches!(kind, "anytls" | "hysteria2" | "tuic");
    let (server, port) = if kind == "hysteria2"
        && address
            .rsplit_once(':')
            .is_some_and(|(_, p)| p.contains([',', '-']))
    {
        let (server, spec) = address.rsplit_once(':')?;
        // Some exporters repeat the entire hop list as mport, including
        // the primary port inside its own range. Never merge conflicting lists.
        hy["ports"] = match hy["ports"].as_str() {
            None => json!(spec),
            Some(repeated) if repeated == spec => json!(crate::document::local_ports(spec)?),
            Some(_) => return None,
        };
        (
            server.trim_matches(['[', ']']),
            spec.split([',', '-']).next()?.parse::<u16>().ok()?,
        )
    } else if default_port && !address.contains(':') {
        (address, 443)
    } else if default_port && address.starts_with('[') && address.ends_with(']') {
        let ip = &address[1..address.len() - 1];
        ip.parse::<std::net::Ipv6Addr>().ok()?;
        (ip, 443)
    } else {
        endpoint(address)?
    };
    let label = if label.is_empty() {
        remarks
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("{kind}-{server}-{port}"))
    } else {
        decode(label)?
    };
    let mut n = json!({"name":label,"type":kind,"server":server,"port":port});
    if let Some(pin) = certificate_pin {
        n["fingerprint"] = json!(pin);
        // A pin always wins over insecure=1, including legacy links.
        local_exception = false;
    } else if local_exception && !saved {
        return None;
    }
    if spider && !reality {
        return None;
    }
    if saved && kind == "hysteria2" {
        if let Some(spec) = hy["ports"].as_str() {
            hy["ports"] = json!(crate::document::local_ports(spec)?);
        }
    }
    if local_exception {
        n["skip-cert-verify"] = json!(true);
    }
    n.as_object_mut()?.extend(hy.as_object()?.clone());
    let auth = decode(credentials)?;
    match kind {
        "vless" => {
            n["uuid"] = json!(auth);
            n["tls"] = json!(tls)
        }
        "vmess" => {
            n["uuid"] = json!(auth);
            n["cipher"] = json!(cipher);
            n["tls"] = json!(tls);
            if encoding.as_deref() == Some("none") {
                n["udp"] = json!(false);
            } else if encoding.is_none() {
                encoding = Some("xudp".into());
            }
        }
        "tuic" => {
            let (id, pw) = auth.split_once(':')?;
            n["uuid"] = json!(id);
            n["password"] = json!(pw);
            if let Some(mode) = relay_mode {
                n["udp-relay-mode"] = json!(mode);
            }
            if let Some(cc) = congestion {
                n["congestion-controller"] = json!(cc);
            }
        }
        "anytls" | "trojan" | "hysteria2" => n["password"] = json!(auth),
        "ss" => {
            let auth = if auth.contains(':') {
                auth
            } else {
                b64(&auth)?
            };
            let (cipher, pwd) = auth.split_once(':')?;
            n["cipher"] = json!(cipher);
            n["password"] = json!(pwd);
        }
        "http" | "socks5" => {
            if tls {
                n["tls"] = json!(true);
            }
            if !auth.is_empty() {
                let (user, pwd) = auth.split_once(':')?;
                n["username"] = json!(user);
                n["password"] = json!(pwd);
            }
        }
        _ => return None,
    }
    if let Some(f) = flow {
        n["flow"] = json!(f);
    }
    if let Some(enc) = encoding {
        n["packet-encoding"] = json!(enc);
    }
    if reality {
        n["reality-opts"] = json!({"public-key":public?,"short-id":sid.unwrap_or_default()});
    } else if public.is_some() || sid.is_some() {
        return None;
    }
    if grpc {
        n["network"] = json!("grpc");
        n["grpc-opts"] = json!({"grpc-service-name":service?});
    } else if service.is_some() {
        return None;
    }
    if xhttp {
        n["network"] = json!("xhttp");
        let o = ws.as_object_mut()?;
        if let Some(headers) = o.remove("headers") {
            o.insert("host".into(), headers["Host"].clone());
        }
        if let Some(mode) = xmode {
            o.insert("mode".into(), json!(mode));
        }
        n["xhttp-opts"] = ws;
    } else if xmode.is_some() {
        return None;
    } else if websocket {
        if ws.get("max-early-data").is_some() && ws.get("early-data-header-name").is_none() {
            ws["early-data-header-name"] = json!("Sec-WebSocket-Protocol");
        }
        n["network"] = json!("ws");
        n["ws-opts"] = ws;
    } else if ws != json!({}) {
        return None;
    }
    if let Some(alpn) = alpn {
        n["alpn"] = alpn;
    }
    if let Some(sni) = sni {
        n["serverName"] = json!(sni)
    }
    Some(n)
}

fn links(text: &str) -> Option<Vec<Value>> {
    let mut out = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|v| !v.is_empty() && !v.starts_with('#'))
    {
        out.push(link(line)?);
        if out.len() > 8192 {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

pub(crate) mod singbox;

pub fn source(text: &str) -> Option<Vec<Value>> {
    if text.len() > 8 << 20 {
        return None;
    }
    if let Some(out) = links(text) {
        return Some(out);
    }
    if let Some(decoded) = b64(text) {
        if let Some(out) = links(&decoded) {
            return Some(out);
        }
    }
    if text.trim_start().starts_with('{') {
        let mut doc: Value = serde_yaml_ng::from_str(text).ok()?;
        if let Some(v) = doc.get_mut("outbounds") {
            let nodes = v.as_array_mut()?;
            if nodes.is_empty() || nodes.len() > 8192 {
                return None;
            }
            return nodes.drain(..).map(singbox::node).collect();
        }
    }
    #[derive(Deserialize)]
    struct Provider {
        proxies: Vec<Value>,
    }
    let provider: Provider = serde_yaml_ng::from_str(text).ok()?;
    if provider.proxies.is_empty() || provider.proxies.len() > 8192 {
        return None;
    }
    provider.proxies.into_iter().map(normalize_node).collect()
}

fn bandwidth(v: &str) -> bool {
    let v = v.trim().to_ascii_lowercase();
    let number = v.strip_suffix("mbps").unwrap_or(&v).trim_end();
    number.parse::<u32>().is_ok()
}

pub(crate) fn normalize_node(mut node: Value) -> Option<Value> {
    let obj = node.as_object_mut()?;
    let kind = obj.get("type")?.as_str()?.to_owned();
    // Only discard known client tuning hints. Keep the typed parsers strict
    // for transport changes, pins, TLS policy and unknown options.
    if let Some(s) = obj.get("port").and_then(Value::as_str) {
        obj.insert("port".into(), json!(s.parse::<u16>().ok()?));
    }
    if obj.get("tfo").is_some_and(Value::is_boolean) {
        obj.remove("tfo");
    }
    if matches!(kind.as_str(), "vless" | "vmess" | "trojan" | "anytls")
        && obj
            .get("client-fingerprint")
            .and_then(Value::as_str)
            .is_some_and(|v| v.is_empty() || browser_preset(v))
    {
        obj.remove("client-fingerprint");
    }
    match kind.as_str() {
        "vless"
            if obj
                .get("encryption")
                .is_some_and(|v| v == "none" || v == "") =>
        {
            obj.remove("encryption");
        }
        "vmess" => {
            if let Some(xudp) = obj.remove("xudp") {
                if xudp.as_bool()? {
                    if obj.get("packet-encoding").is_some_and(|v| v != "xudp") {
                        return None;
                    }
                    obj.insert("packet-encoding".into(), json!("xudp"));
                }
            }
            for key in ["global-padding", "authenticated-length", "packet-addr"] {
                if obj.get(key) == Some(&Value::Bool(false)) {
                    obj.remove(key);
                }
            }
        }
        "hy2" | "hysteria2" => {
            for key in ["up", "down"] {
                if obj
                    .get(key)
                    .is_some_and(|v| v.is_u64() || v.as_str().is_some_and(bandwidth))
                {
                    obj.remove(key);
                }
            }
        }
        "tuic" => {
            for key in ["reduce-rtt", "fast-open", "zero-rtt-handshake"] {
                if obj.get(key).is_some_and(Value::is_boolean) {
                    obj.remove(key);
                }
            }
            if obj.get("heartbeat-interval").is_some_and(Value::is_u64) {
                obj.remove("heartbeat-interval");
            }
        }
        "anytls" => {
            for key in [
                "idle-session-check-interval",
                "idle-session-timeout",
                "min-idle-session",
            ] {
                if obj.get(key).is_some_and(Value::is_u64) {
                    obj.remove(key);
                }
            }
        }
        _ => {}
    }
    if let Some(via) = obj.remove("dialerProxy") {
        if obj.insert("dialer-proxy".into(), via).is_some() {
            return None;
        }
    }
    if matches!(kind.as_str(), "vless" | "vmess") && !obj.contains_key("tls") {
        obj.insert("tls".into(), json!(false));
    }
    if obj.get("network").is_some_and(|t| t == "tcp" || t == "raw") {
        obj.remove("network");
    }
    if let Some(skip) = obj.remove("skip-cert-verify") {
        let pinned = matches!(kind.as_str(), "hy2" | "hysteria2")
            && obj.get("fingerprint").is_some_and(Value::is_string);
        if skip != false && !(skip == true && pinned) {
            return None;
        }
    }
    for key in ["servername", "sni"] {
        if let Some(v) = obj.remove(key) {
            if obj.insert("serverName".into(), v).is_some() {
                return None;
            }
        }
    }
    if let Some(value) = obj.get_mut("password") {
        if value.is_number() {
            *value = Value::String(value.to_string())
        }
    }
    Some(node)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Clash {
    #[serde(default)]
    mixed_port: u16,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    allow_lan: bool,
    #[serde(default)]
    log_level: Option<String>,
    #[serde(default)]
    proxies: Vec<Value>,
    #[serde(default)]
    proxy_groups: Vec<Value>,
    #[serde(default)]
    rule_providers: HashMap<String, Value>,
    rules: Vec<String>,
}

pub(crate) fn clash(text: &str) -> Result<Value, String> {
    let c: Clash = serde_yaml_ng::from_str(text).map_err(|_| "unsupported Clash profile")?;
    if c.allow_lan
        || c.mode
            .as_deref()
            .is_some_and(|m| !m.eq_ignore_ascii_case("rule"))
    {
        return Err("only loopback rule mode is supported".into());
    }
    let _ = c.log_level;
    let nodes: Vec<_> = c
        .proxies
        .into_iter()
        .map(normalize_node)
        .collect::<Option<_>>()
        .ok_or("unsupported Clash node settings")?;
    let mut groups = Vec::new();
    for mut g in c.proxy_groups {
        let o = g.as_object_mut().ok_or("invalid Clash group")?;
        let members = o.remove("proxies").ok_or("missing proxies")?;
        if o.get("type").and_then(Value::as_str) == Some("select") && !o.contains_key("initial") {
            o.insert(
                "initial".into(),
                members.get(0).cloned().ok_or("empty group")?,
            );
        }
        if o.insert("members".into(), members).is_some() {
            return Err("duplicate group members".into());
        }
        groups.push(g);
    }
    let mut sets = HashMap::new();
    for (name, mut set) in c.rule_providers {
        if set.as_object_mut().and_then(|o| o.remove("type")) != Some(json!("inline")) {
            return Err("rule provider requires inline payload".into());
        }
        sets.insert(name, set);
    }
    if c.rules.iter().any(|s| s.contains(['\r', '\n'])) {
        return Err("invalid multiline rule".into());
    }
    Ok(
        json!({"version":1,"mixedPort":c.mixed_port,"nodes":nodes,"groups":groups,"ruleSets":sets,"rules":c.rules.join("\n")}),
    )
}

fn filter(input: Option<Value>) -> Result<Option<crate::rules::Pattern>, String> {
    let Some(input) = input else { return Ok(None) };
    let s = input.as_str().ok_or("invalid group filter")?;
    if s.is_empty() {
        return Ok(None);
    }
    crate::rules::Pattern::compile(s, false)
        .map(Some)
        .ok_or_else(|| "invalid group filter".into())
}

pub(crate) mod renames;

#[derive(Default)]
pub struct ImportReport {
    pub sources: renames::Sources,
    pub app: bool,
    pub skipped: usize,
    pub empty_groups: std::collections::BTreeSet<String>,
    pub local_tls_exceptions: HashSet<String>,
    pub local_network: bool,
}

/// Every manual link was skipped and no source has a node.
pub(crate) const NO_USABLE_NODE: &str = "no usable node";

/// `remembered`: on a first compile, the endpoints the core remembers for
/// the names it was pointed at (PL2-M1, src/selections.rs).
pub fn config(
    text: &str,
    previous: Option<&renames::Sources>,
    remembered: Option<&HashMap<String, renames::Endpoint>>,
) -> Result<(Value, ImportReport), String> {
    let mut value = if text.trim_start().starts_with('{') {
        serde_json::from_str::<Value>(text)
            .map_err(|e| format!("invalid configuration at line {}", e.line()))?
    } else {
        clash(text)?
    };
    let root = value
        .as_object_mut()
        .ok_or("configuration must be an object")?;
    let partial = match root.remove("allowPartialSources") {
        None | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) if root.contains_key("appProfile") => true,
        _ => return Err("invalid source import mode".into()),
    };
    let mut report = ImportReport::default();
    let mut imported = Vec::new();
    let mut all_skipped = false;
    if let Some(raw) = root.remove("shareLinks") {
        let text = raw.as_str().ok_or("invalid shareLinks")?;
        if partial && !text.trim().is_empty() && text.lines().any(|s| s.trim().contains("://")) {
            let saved: HashSet<String> = serde_json::from_value(
                root.remove("savedManualLinks").unwrap_or_else(|| json!([])),
            )
            .map_err(|_| "invalid saved links")?;
            let (mut nodes, summary) = crate::document::manual_links(text, &saved)
                .map_err(|_| "invalid or unsupported share links")?;
            for node in &mut nodes {
                if node["skip-cert-verify"] == true {
                    node.as_object_mut().unwrap().remove("skip-cert-verify");
                    report
                        .local_tls_exceptions
                        .insert(node["name"].as_str().ok_or("missing node name")?.to_owned());
                }
            }
            report.skipped += summary["skipped"].as_u64().unwrap_or(0) as usize;
            all_skipped = nodes.is_empty();
            imported.extend(nodes);
        } else if !text.trim().is_empty() {
            imported.extend(source(text).ok_or("invalid or unsupported share links")?);
        }
    }
    let mut sources = HashSet::new();
    let mut origins = HashMap::new();
    if let Some(bodies) = root.remove("sourceBodies") {
        for (id, raw) in bodies.as_object().ok_or("sourceBodies must be an object")? {
            if !super::policy::valid_name(id) {
                return Err("invalid source id".into());
            }
            sources.insert(id.clone());
            let raw = raw.as_str().ok_or("invalid source")?;
            let local = root
                .get("appProfile")
                .and_then(|p| p["localSources"].as_array())
                .is_some_and(|list| list.iter().any(|entry| entry["id"] == *id));
            // Only the app may opt in to the same per-node checks used on
            // file import. Keep the saved source unmodified.
            // A chained node must be checked together with its upstream.
            // Never turn a chain into two unrelated single-hop nodes.
            let nodes = if partial {
                let (nodes, summary) = crate::document::source_nodes(raw, local)
                    .map_err(|_| "no compatible source nodes")?;
                report.skipped += summary["skipped"].as_u64().unwrap_or(0) as usize;
                nodes
            } else {
                source(raw).ok_or("unsupported subscription body")?
            };
            for mut node in nodes {
                let label = node["name"].as_str().ok_or("missing source node name")?;
                let label = format!("{label} · {id}");
                if node["skip-cert-verify"] == true {
                    node.as_object_mut().unwrap().remove("skip-cert-verify");
                    report.local_tls_exceptions.insert(label.clone());
                }
                origins.insert(label.clone(), id.clone());
                node["name"] = json!(label);
                if let Some(via) = node["dialer-proxy"].as_str() {
                    node["dialer-proxy"] = json!(format!("{via} · {id}"));
                }
                imported.push(node);
            }
        }
    }
    let nodes = root
        .entry("nodes")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("invalid nodes")?;
    nodes.extend(imported);
    // Starting without the nodes the user stored would send everything direct.
    if all_skipped && nodes.is_empty() {
        return Err(NO_USABLE_NODE.into());
    }
    if nodes.len() > 8192 {
        return Err("too many nodes".into());
    }
    report.sources = renames::Sources::collect(nodes, &origins, previous);
    if let Some(remembered) = remembered.filter(|_| previous.is_none()) {
        report.sources.follow_remembered(remembered, nodes);
    }
    let names = nodes
        .iter()
        .filter_map(|n| n.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect::<Vec<_>>();
    let app = root.contains_key("appProfile");
    report.app = app;
    // Before app_profile adds the final MATCH, as when hosts composed the rules.
    report.local_network = crate::builtin::apply(root)?;
    report.sources.referenced = renames::Sources::references(root);
    app_profile(root, &names, &sources)?;
    report.sources.project(root);
    migrate_geo(root)?;
    if let Some(groups) = root.get_mut("groups") {
        let groups = groups.as_array_mut().ok_or("invalid groups")?;
        let mut known = HashSet::from([
            "DIRECT".to_owned(),
            "REJECT".to_owned(),
            "REJECT-DROP".to_owned(),
        ]);
        known.extend(names.iter().cloned());
        known.extend(
            groups
                .iter()
                .filter_map(|g| g["name"].as_str().map(str::to_owned)),
        );
        for g in groups {
            let o = g.as_object_mut().ok_or("invalid group")?;
            let include = filter(o.remove("filter"))?;
            let exclude = filter(o.remove("excludeFilter"))?;
            let ids: Vec<String> =
                serde_json::from_value(o.remove("sources").unwrap_or_else(|| json!([])))
                    .map_err(|_| "invalid group sources")?;
            if !app && ids.iter().any(|id| !sources.contains(id)) {
                return Err("unknown group source".into());
            }
            let expand = include.is_some() || !ids.is_empty();
            if !app && !expand {
                continue;
            }
            let initial = o.get("initial").cloned();
            let members = o
                .entry("members")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("invalid member list")?;
            if app {
                if members.iter().any(|v| !v.is_string()) {
                    return Err("invalid group member".into());
                }
                members.retain(|v| v.as_str().is_some_and(|s| known.contains(s)));
            }
            for n in names.iter().filter(|_| expand) {
                if !ids.is_empty() && !origins.get(n).is_some_and(|id| ids.contains(id)) {
                    continue;
                }
                let label = if origins.contains_key(n) {
                    n.rsplit_once(" · ").map_or(n.as_str(), |(label, _)| label)
                } else {
                    n
                };
                if include.as_ref().is_some_and(|re| !re.is_match(label))
                    || exclude.as_ref().is_some_and(|re| re.is_match(label))
                {
                    continue;
                }
                if !members.iter().any(|m| m == n) {
                    members.push(json!(n))
                }
            }
            // Region filters may legitimately match no nodes. Preserve the
            // name for referring selectors, but keep it closed until a refresh.
            if app && members.is_empty() {
                let name = o
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or("invalid group name")?;
                report.empty_groups.insert(name.to_owned());
                o.insert("members".into(), json!(["REJECT"]));
                o.insert("type".into(), json!("select"));
                o.insert("initial".into(), json!("REJECT"));
                for k in ["url", "interval", "tolerance"] {
                    o.remove(k);
                }
                continue;
            }
            let first = members.first().cloned();
            if app
                && initial
                    .as_ref()
                    .is_some_and(|v| v.is_string() && !members.contains(v))
            {
                o.remove("initial");
            }
            if o.get("type").and_then(Value::as_str) == Some("select") && !o.contains_key("initial")
            {
                o.insert("initial".into(), first.ok_or("empty group")?);
            }
        }
    }
    Ok((value, report))
}

// Match Go's GEO migration only for published sets shipped with the core.
// Never silently omit a block rule or replace a user-defined set.
fn migrate_geo(root: &mut serde_json::Map<String, Value>) -> Result<(), String> {
    let Some(rules) = root.get("rules").and_then(Value::as_str) else {
        return Ok(());
    };
    let mut additions = HashMap::new();
    let mut lines = Vec::new();
    for line in rules.lines() {
        let mut fields = line.split(',').map(str::trim);
        let kind = fields.next().unwrap_or("");
        let key = if kind.eq_ignore_ascii_case("GEOIP") {
            "geoip"
        } else if kind.eq_ignore_ascii_case("GEOSITE") {
            "geosite"
        } else {
            lines.push(line.to_owned());
            continue;
        };
        let mut code = fields
            .next()
            .ok_or("missing GEO code")?
            .to_ascii_lowercase();
        if code == "lan" {
            code = "private".into();
        }
        let target = fields.next().ok_or("missing GEO target")?;
        let suffix = match (fields.next(), fields.next()) {
            (None, None) => "",
            (Some("no-resolve"), None) => ",no-resolve",
            _ => return Err("invalid GEO parameters".into()),
        };
        let name = format!("{key}-{code}");
        let url = format!("https://github.com/fly-go-run/rabbo-rules/raw/release/{key}/{code}.txt");
        let behavior = if key == "geoip" { "ipcidr" } else { "domain" };
        additions.insert(name.clone(), json!({"behavior":behavior,"snapshot":url}));
        lines.push(format!("RULE-SET,{name},{target}{suffix}"));
    }
    if !additions.is_empty() {
        let sets = root
            .entry("ruleSets")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("invalid GEO sets")?;
        for (name, def) in additions {
            if let Some(old) = sets.get(&name) {
                // Reuse the app's existing built-in, including its refresh
                // interval. Never substitute a different root or payload.
                if old["snapshot"] != def["snapshot"]
                    || old["behavior"] != def["behavior"]
                    || old.get("payload").is_some()
                {
                    return Err("GEO set conflicts with existing definition".into());
                }
                continue;
            }
            sets.insert(name, def);
        }
        root.insert("rules".into(), json!(lines.join("\n")));
    }
    Ok(())
}

fn app_profile(
    root: &mut serde_json::Map<String, Value>,
    names: &[String],
    sources: &HashSet<String>,
) -> Result<(), String> {
    let Some(input) = root.remove("appProfile") else {
        return Ok(());
    };
    let mut p = match input {
        Value::String(v) if v.trim().is_empty() => json!({"version":1}),
        Value::String(v) => serde_json::from_str(&v).map_err(|_| "invalid Rabbo profile")?,
        object => object,
    };
    let p = p.as_object_mut().ok_or("profile must be an object")?;
    // Go encodes absent slices as null in Android's stored document.
    p.retain(|k, v| {
        !v.is_null()
            || !matches!(
                k.as_str(),
                "groups"
                    | "ruleSets"
                    | "subscriptions"
                    | "localSources"
                    | "chains"
                    | "systemDNSDomains"
                    | "tailscale"
                    | "intranetDomains"
            )
    });
    if p.remove("version") != Some(json!(1)) {
        return Err("unsupported Rabbo profile version".into());
    }
    if let Some(port) = p.remove("mixedPort") {
        root.insert("mixedPort".into(), port);
    }
    if p.remove("tailscale")
        .is_some_and(|v| v.get("enabled") != Some(&Value::Bool(false)))
    {
        return Err("Tailscale profile not supported".into());
    }
    if let Some(chains) = p.remove("chains") {
        if root.insert("chains".into(), chains).is_some() {
            return Err("duplicate chains".into());
        }
    }
    if let Some(domains) = p.remove("intranetDomains") {
        let dns = root
            .entry("dns")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("invalid DNS")?;
        let filter = dns
            .entry("fakeIpFilter")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("invalid filter")?;
        for d in domains.as_array().ok_or("invalid intranet domains")? {
            filter.push(json!(d
                .as_str()
                .ok_or("invalid domain")?
                .trim_start_matches("+.")));
        }
        p.entry("systemDNSDomains")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("invalid system domains")?
            .extend(domains.as_array().unwrap().iter().cloned());
    }
    for key in ["subscriptions", "localSources"] {
        let entries = p.remove(key).unwrap_or_else(|| json!([]));
        for entry in entries.as_array().ok_or("invalid profile sources")? {
            let id = entry
                .get("id")
                .and_then(Value::as_str)
                .ok_or("missing source id")?;
            if !sources.contains(id) {
                return Err("profile source requires a body".into());
            }
        }
    }
    let mut sets = serde_json::Map::new();
    let mut rule_bodies: HashMap<String, String> =
        serde_json::from_value(root.remove("ruleBodies").unwrap_or_else(|| json!({})))
            .map_err(|_| "invalid rule bodies")?;
    let entries = p.remove("ruleSets").unwrap_or_else(|| json!([]));
    for item in entries.as_array().ok_or("invalid profile rule sets")? {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .ok_or("invalid set name")?;
        let url = item
            .get("url")
            .and_then(Value::as_str)
            .ok_or("missing set URL")?;
        let mut def = if url.starts_with("secret:") {
            let body = rule_bodies
                .remove(name)
                .ok_or("missing external rule set")?;
            let def: Value =
                serde_json::from_str(&body).map_err(|_| "invalid external rule set")?;
            if def["behavior"] != item["behavior"] || !def["payload"].is_array() {
                return Err("rule set behavior mismatch".into());
            }
            def
        } else {
            if item["format"] != "text" {
                return Err("unsupported profile rule set format".into());
            }
            json!({"behavior":item["behavior"],"snapshot":url})
        };
        if let Some(interval) = item["interval"].as_u64() {
            def["interval"] = json!(interval);
        }
        if sets.insert(name.to_owned(), def).is_some() {
            return Err("duplicate rule set".into());
        }
    }
    if !rule_bodies.is_empty() {
        return Err("unused rule set".into());
    }
    if let Some(domains) = p.remove("systemDNSDomains") {
        root.entry("dns")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("invalid DNS config")?
            .insert("systemDomains".into(), domains);
    }
    let group_list = p.remove("groups").unwrap_or_else(|| json!([]));
    let mut groups = group_list
        .as_array()
        .ok_or("invalid profile groups")?
        .clone();
    if !p.is_empty() {
        return Err("unrecognized Rabbo profile setting".into());
    }
    let probe = crate::defaults::PROBE_URL;
    for g in &mut groups {
        if g["members"].is_null() {
            g["members"] = json!([]);
        }
        if let Some(obj) = g.as_object_mut() {
            obj.retain(|k, v| {
                !(v.is_null()
                    || matches!(k.as_str(), "initial" | "filter" | "excludeFilter") && v == ""
                    || matches!(k.as_str(), "interval" | "tolerance") && v == 0)
            });
        }
        if g["type"] == "url-test" || g["type"] == "fallback" {
            g["url"] = json!(probe);
            if g["interval"] == 0 {
                g["interval"] = Value::Null;
            }
        }
    }
    if names.is_empty() {
        groups.push(
            json!({"name":crate::defaults::AUTO,"members":["REJECT"],"type":"select","initial":"REJECT"}),
        );
    } else {
        groups.push(
            json!({"name":crate::defaults::AUTO,"type":"url-test","members":names,"url":probe}),
        );
    }
    let mut pick = vec![crate::defaults::AUTO, "DIRECT"];
    pick.extend(names.iter().map(String::as_str));
    groups.push(json!({"name":crate::defaults::SELECT,"type":"select","members":pick,"initial":crate::defaults::AUTO}));
    if root.insert("groups".into(), Value::Array(groups)).is_some()
        || root
            .insert("ruleSets".into(), Value::Object(sets))
            .is_some()
    {
        return Err("ambiguous Rabbo groups or rule sets".into());
    }
    let rules = root.get_mut("rules").ok_or("missing rules")?;
    let text = rules.as_str().ok_or("invalid rules")?;
    if !text.lines().any(|line| line.trim().starts_with("MATCH,")) {
        *rules = json!(format!("{text}\n{}", crate::defaults::MATCH_GLOBAL))
    }
    Ok(())
}

// v2rayN v2 links store both numeric and string spellings for the port
// and alterId. Reject options we cannot preserve rather than losing TLS.
fn vmess_link(raw: &str) -> Option<Value> {
    let decoded = b64(raw)?;
    let mut doc = serde_json::from_str::<Value>(&decoded)
        .ok()?
        .as_object()?
        .clone();
    if doc.get("allowInsecure") == Some(&Value::Bool(false)) {
        doc.remove("allowInsecure");
    }
    let mut take = |key: &str| -> Option<String> {
        match doc.remove(key) {
            Some(Value::String(s)) => Some(s),
            Some(Value::Number(n)) => Some(n.to_string()),
            None | Some(Value::Null) => Some(String::new()),
            _ => None,
        }
    };
    if !matches!(take("v")?.as_str(), "" | "2")
        || !matches!(take("aid")?.as_str(), "" | "0")
        || !matches!(take("type")?.as_str(), "" | "none")
    {
        return None;
    }
    let server = take("add")?;
    let port = take("port")?.parse::<u16>().ok()?;
    let id = take("id")?;
    let mut name = take("ps")?;
    if name.is_empty() {
        name = format!("vmess-{server}-{port}");
    }
    let cipher = take("scy")?;
    let tls = match take("tls")?.as_str() {
        "tls" => true,
        "" | "none" => false,
        _ => return None,
    };
    let mut node = json!({"type":"vmess","packet-encoding":"xudp","name":name,"server":server,"port":port,"uuid":id,"cipher":cipher,"tls":tls});
    let sni = take("sni")?;
    let fp = take("fp")?;
    if !fp.is_empty() && !browser_preset(&fp) {
        return None;
    }
    if !sni.is_empty() {
        node["serverName"] = json!(sni);
    }
    let alpn = take("alpn")?;
    if !alpn.is_empty() {
        node["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
    }
    let host = take("host")?;
    let path = take("path")?;
    match take("net")?.as_str() {
        "tcp" | "" if host.is_empty() && path.is_empty() => {}
        "ws" => {
            node["network"] = json!("ws");
            let mut opts = json!({});
            let ed = take("ed")?;
            let eh = take("eh")?;
            if !ed.is_empty() {
                opts["max-early-data"] = json!(ed.parse::<u16>().ok()?);
                opts["early-data-header-name"] = json!("Sec-WebSocket-Protocol");
            }
            if !eh.is_empty() {
                opts["early-data-header-name"] = json!(eh);
            }
            if !path.is_empty() {
                opts["path"] = json!(path);
            }
            if !host.is_empty() {
                opts["headers"] = json!({"Host":host});
            }
            node["ws-opts"] = opts;
        }
        "grpc" if host.is_empty() => {
            node["network"] = json!("grpc");
            node["grpc-opts"] = json!({"grpc-service-name":path});
        }
        _ => return None,
    }
    if !matches!(take("allowInsecure")?.as_str(), "" | "0" | "false") {
        return None;
    }
    if doc.values().any(|v| !v.is_null() && v != "") {
        return None;
    }
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn anytls_hpkp_preserves_and_requires_the_certificate_pin() {
        let pin = "ab".repeat(32);
        let base = "anytls://test@proxy.test:443?hpkp=";
        let node = link(&format!("{base}{pin}#Pinned")).unwrap();
        assert_eq!(node["fingerprint"], pin);
        let validate = |value: &str| {
            let cfg = json!({"version":1,"shareLinks":format!("{base}{value}#Pinned"),"rules":"MATCH,Pinned"});
            crate::Core::validate(&cfg.to_string())
        };
        assert!(validate(&pin).is_ok());
        for bad in ["", "bad", &"zz".repeat(32), &format!("{pin}&hpkp={pin}")] {
            assert!(validate(bad).is_err());
        }
    }

    #[test]
    fn vmess_form_keeps_xudp_and_explicit_tcp_only() {
        let base="vmess://1327f091-c2bb-4e7e-9b41-321f9b5f1118@proxy.test:443?encryption=auto&security=tls&type=ws&path=%2Fws";
        let node = link(base).unwrap();
        assert_eq!(node["packet-encoding"], "xudp");
        assert_eq!(node["ws-opts"]["path"], "/ws");
        assert_eq!(node["tls"], true);
        let node = link(&format!("{base}&packetEncoding=none")).unwrap();
        assert_eq!(node["udp"], false);
        assert_eq!(node["packet-encoding"], "none");
    }
}
