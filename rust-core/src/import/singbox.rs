// Only translate tagged server outbounds. Route selectors, multiplexing,
// SPKI pins, unrecognized TLS fields, etc. must not silently disappear.
use super::{json, normalize_node, Value};

pub(crate) fn node(mut raw: Value) -> Option<Value> {
    let obj = raw.as_object_mut()?;
    let kind = obj.remove("type")?;
    let kind = match kind.as_str()? {
        "shadowsocks" => "ss",
        "socks" => {
            if obj.remove("version").is_some_and(|v| v != "5" && v != 5) {
                return None;
            }
            "socks5"
        }
        k @ ("vless" | "vmess" | "trojan" | "http" | "hysteria2" | "tuic" | "anytls") => k,
        _ => return None,
    };
    let mut node = json!({"name":obj.remove("tag")?,"type":kind,"server":obj.remove("server")?});
    for (key, target) in [
        ("username", "username"),
        ("password", "password"),
        ("uuid", "uuid"),
        ("flow", "flow"),
        ("detour", "dialer-proxy"),
        ("tcp_fast_open", "tfo"),
        ("packet_encoding", "packet-encoding"),
        ("alter_id", "alterId"),
        ("global_padding", "global-padding"),
        ("congestion_control", "congestion-controller"),
        ("udp_relay_mode", "udp-relay-mode"),
    ] {
        if let Some(v) = obj.remove(key) {
            node[target] = v;
        }
    }
    if let Some(network) = obj.remove("network") {
        match network.as_str()? {
            "tcp" => node["udp"] = json!(false),
            "" => {}
            _ => return None,
        }
    }
    match kind {
        "ss" => node["cipher"] = obj.remove("method")?,
        "vmess" => node["cipher"] = obj.remove("security").unwrap_or(json!("auto")),
        "tuic" => {
            if let Some(v) = obj.remove("zero_rtt_handshake") {
                node["zero-rtt-handshake"] = v;
            }
            if let Some(v) = obj.remove("heartbeat") {
                node["heartbeat-interval"] = json!(seconds(&v)?);
            }
        }
        "anytls" => {
            for key in ["idle_session_check_interval", "idle_session_timeout"] {
                if let Some(v) = obj.remove(key) {
                    node[key.replace('_', "-")] = json!(seconds(&v)?);
                }
            }
            if let Some(v) = obj.remove("min_idle_session") {
                node["min-idle-session"] = v;
            }
        }
        "hysteria2" => {
            if let Some(v) = obj.remove("hop_interval") {
                node["hop-interval"] = json!(seconds(&v)?);
            }
            for key in ["up", "down"] {
                if let Some(v) = obj.remove(&format!("{key}_mbps")) {
                    node[key] = v;
                }
            }
            if let Some(mut v) = obj.remove("obfs") {
                let obfs = v.as_object_mut()?;
                node["obfs"] = obfs.remove("type")?;
                node["obfs-password"] = obfs.remove("password")?;
                if !obfs.is_empty() {
                    return None;
                }
            }
            if let Some(v) = obj.remove("server_ports") {
                let ports = v
                    .as_array()?
                    .iter()
                    .map(|port| Some(port.as_str()?.replace(':', "-")))
                    .collect::<Option<Vec<_>>>()?
                    .join(",");
                node["port"] = json!(ports.split(['-', ',']).next()?.parse::<u16>().ok()?);
                node["ports"] = json!(ports);
            }
        }
        _ => {}
    }
    if node["port"].is_null() {
        node["port"] = obj.remove("server_port")?;
    }
    if let Some(mut v) = obj.remove("tls") {
        let tls = v.as_object_mut()?;
        let enabled = tls.remove("enabled")?.as_bool()?;
        node["tls"] = json!(enabled);
        if enabled {
            if let Some(v) = tls.remove("server_name") {
                node["serverName"] = v;
            }
            if let Some(v) = tls.remove("alpn") {
                node["alpn"] = v;
            }
            if let Some(mut v) = tls.remove("utls") {
                let utls = v.as_object_mut()?;
                if utls.remove("enabled")?.as_bool()? {
                    node["client-fingerprint"] =
                        utls.remove("fingerprint").unwrap_or(json!("chrome"));
                }
                if !utls.is_empty() {
                    return None;
                }
            }
            if let Some(mut v) = tls.remove("reality") {
                let reality = v.as_object_mut()?;
                if reality.remove("enabled")?.as_bool()? {
                    node["reality-opts"] = json!({"public-key":reality.remove("public_key")?,"short-id":reality.remove("short_id").unwrap_or(json!(""))});
                }
                if !reality.is_empty() {
                    return None;
                }
            }
        }
        if tls.remove("insecure").is_some_and(|v| v != false) || !tls.is_empty() {
            return None;
        }
    }
    if let Some(mut v) = obj.remove("transport") {
        let transport = v.as_object_mut()?;
        let network = transport.remove("type")?;
        match network.as_str()? {
            "ws" => {
                for key in ["max_early_data", "early_data_header_name"] {
                    if let Some(v) = transport.remove(key) {
                        transport.insert(key.replace('_', "-"), v);
                    }
                }
                node["ws-opts"] = v;
            }
            "grpc" => {
                node["grpc-opts"] = json!({"grpc-service-name":transport.remove("service_name")?});
                if !transport.is_empty() {
                    return None;
                }
            }
            _ => return None,
        }
        node["network"] = network;
    }
    if !obj.is_empty() {
        return None;
    }
    normalize_node(node)
}

fn seconds(value: &Value) -> Option<u64> {
    value.as_str()?.strip_suffix('s')?.parse().ok()
}
