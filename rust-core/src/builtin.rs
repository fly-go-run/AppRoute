// The built-in rules, defined once for every host (PL1 P2). Hosts pass their
// platform and the owner's intranet suffixes in the configuration's
// `builtinRules`; the core puts these rules in front of the user's own.
// Owner, 2026-12-17: a user, module or policy rule never overrides the local
// network, so its block comes first on every platform.
use serde_json::{Map, Value};
use std::net::IpAddr;

pub(crate) const POLICY_HEADER: &str = "# 应用策略（由 AppRoute 生成）";
pub(crate) const POLICY_FOOTER: &str = "# 应用策略结束";

// LAN1. DNS on port 53 is left to the rules, and the tailnet's ULA range is
// routed to the tailnet before any rule (`Policy::trace_at`).
const LAN: [&str; 9] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "fe80::/10",
    "fc00::/7",
    "ff00::/8",
];
const ULA: &str = "fc00::/7";
const TAILNET_ULA: &str = "fd7a:115c:a1e0::/48";
const DNS_PORT: u16 = 53;

// IN1: habitual internal suffixes public DNS does not answer
// (`IntranetDomains.builtin` in Shared/IntranetDomains.swift).
const INTRANET: [&str; 6] = ["corp", "home", "internal", "intranet", "lan", "localdomain"];

// Apple only: the captive-portal assistant's probes and the OS services that
// must not depend on a node (`BuiltinDirect` in App/Logic/BuiltinDirect.swift).
const CAPTIVE: [&str; 6] = [
    "captive.apple.com",
    "www.apple.com",
    "connectivitycheck.gstatic.com",
    "www.msftconnecttest.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
];
const SYSTEM_SUFFIXES: [&str; 9] = [
    "push.apple.com",
    "time.apple.com",
    "time-ios.apple.com",
    "time-macos.apple.com",
    "swscan.apple.com",
    "swdist.apple.com",
    "swcdn.apple.com",
    "updates.cdn-apple.com",
    "gs-loc.apple.com",
];
const SYSTEM_PROCESSES: [&str; 2] = ["/usr/libexec/apsd", "/usr/libexec/locationd"];

/// Android's default rules (document.rs `default_rules`).
pub(crate) const ANDROID_DEFAULT_RULES: &str = "DOMAIN-SUFFIX,local,DIRECT\nDOMAIN-SUFFIX,lan,DIRECT\nDOMAIN-SUFFIX,cn,DIRECT\nRULE-SET,geosite-cn,DIRECT\nRULE-SET,geoip-cn,DIRECT,no-resolve\nMATCH,节点选择";

// Before P2, Android's `default_rules` and `upgrade_android_rules` stored this
// block in the owner's text, and only right before the default rules at the
// end. The core's block covers it.
const LEGACY_ANDROID_LAN: &str = "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n\
    IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n\
    IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n\
    IP-CIDR6,fc00::/7,DIRECT,no-resolve";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Platform {
    Apple,
    Android,
    Router,
}

fn rule_for(cidr: &str) -> String {
    let kind = if cidr.contains(':') {
        "IP-CIDR6"
    } else {
        "IP-CIDR"
    };
    let tailnet = if cidr == ULA {
        format!(",(NOT,((IP-CIDR6,{TAILNET_ULA},no-resolve)))")
    } else {
        String::new()
    };
    format!("AND,(({kind},{cidr},no-resolve){tailnet},(NOT,((DST-PORT,{DNS_PORT})))),DIRECT")
}

/// The local-network block, in matching order.
pub(crate) fn lan_rules() -> impl Iterator<Item = String> {
    LAN.iter().map(|cidr| rule_for(cidr))
}

fn contains(cidr: &str, ip: IpAddr) -> bool {
    let (net, bits) = cidr.split_once('/').expect("built-in CIDR");
    let bits: u32 = bits.parse().expect("built-in prefix");
    match (net.parse().expect("built-in address"), ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

/// The range of the local-network block an address is in, by the same
/// table as the rules (the port is not considered).
pub(crate) fn lan_range(ip: IpAddr) -> Option<&'static str> {
    let ip = ip.to_canonical();
    LAN.iter()
        .copied()
        .find(|cidr| contains(cidr, ip) && !(*cidr == ULA && contains(TAILNET_ULA, ip)))
}

/// Lines of the block at the top of composed rules.
pub(crate) const LAN_RULE_COUNT: usize = LAN.len();

/// The line of the block a flow to this address and port matches.
pub(crate) fn lan_index(ip: IpAddr, port: u16) -> Option<usize> {
    let range = lan_range(ip).filter(|_| port != DNS_PORT)?;
    LAN.iter().position(|cidr| *cidr == range)
}

/// The block's rule a flow to this address and port matches, for paths that
/// do not run the rules (an app the host forces to a proxy).
pub(crate) fn lan_rule(ip: IpAddr, port: u16) -> Option<String> {
    lan_index(ip, port).map(|i| rule_for(LAN[i]))
}

fn intranet_rules(user: &[String]) -> impl Iterator<Item = String> + '_ {
    INTRANET
        .iter()
        .copied()
        .chain(user.iter().map(String::as_str))
        .map(|suffix| format!("AND,((DOMAIN-SUFFIX,{suffix}),(IN-NAME,approute)),DIRECT"))
}

fn apple_direct() -> impl Iterator<Item = String> {
    CAPTIVE
        .iter()
        .map(|host| format!("DOMAIN,{host},DIRECT"))
        .chain(
            SYSTEM_SUFFIXES
                .iter()
                .map(|s| format!("DOMAIN-SUFFIX,{s},DIRECT")),
        )
        .chain(
            SYSTEM_PROCESSES
                .iter()
                .map(|p| format!("PROCESS-PATH,{p},DIRECT")),
        )
}

/// Android's text without the legacy LAN block, when the block is where the
/// old code put it: directly before the default rules that end the text.
/// Anything else, including a copy the owner wrote, stays.
pub(crate) fn strip_legacy_lan(rules: &str) -> Option<String> {
    let body = rules.trim_end();
    let head = body
        .strip_suffix(ANDROID_DEFAULT_RULES)?
        .strip_suffix('\n')?
        .strip_suffix(LEGACY_ANDROID_LAN)?;
    if !(head.is_empty() || head.ends_with('\n')) {
        return None;
    }
    Some(format!(
        "{head}{ANDROID_DEFAULT_RULES}{}",
        &rules[body.len()..]
    ))
}

/// The rules the core runs: the local-network block, then per platform the
/// intranet block (Apple), then the host's lines. Apple's captive-portal and
/// system-service rules go right after the app-policy block, or first when
/// there is none. Only Android's text can hold the legacy block.
pub(crate) fn compose(rules: &str, platform: Platform, intranet: &[String]) -> String {
    let stripped = (platform == Platform::Android)
        .then(|| strip_legacy_lan(rules))
        .flatten();
    let rules = stripped.as_deref().unwrap_or(rules);
    let mut out: Vec<String> = lan_rules().collect();
    let mut lines: Vec<String> = rules.split('\n').map(str::to_owned).collect();
    if platform == Platform::Apple {
        out.extend(intranet_rules(intranet));
        let at = if lines.first().map(String::as_str) == Some(POLICY_HEADER) {
            lines
                .iter()
                .position(|l| l == POLICY_FOOTER)
                .map_or(0, |i| i + 1)
        } else {
            0
        };
        lines.splice(at..at, apple_direct());
    }
    out.extend(lines);
    out.join("\n")
}

// A suffix as IntranetDomains.normalize stores it: lowercase IDNA ASCII,
// no trailing dot, no wildcard. Anything else could inject rule syntax.
fn valid_suffix(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
        && !s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Applies a configuration's `builtinRules` request to its `rules`. Without
/// the field the rules are used as given (standalone files, probes). Returns
/// whether the local-network block is in effect.
pub(crate) fn apply(root: &mut Map<String, Value>) -> Result<bool, String> {
    let Some(request) = root.remove("builtinRules") else {
        return Ok(false);
    };
    let mut request = match request {
        Value::Object(o) => o,
        _ => return Err("invalid builtinRules".into()),
    };
    let platform = match request.remove("platform").as_ref().and_then(Value::as_str) {
        Some("apple") => Platform::Apple,
        Some("android") => Platform::Android,
        Some("router") => Platform::Router,
        _ => return Err("unsupported builtinRules platform".into()),
    };
    let intranet: Vec<String> = match request.remove("intranetDomains") {
        None => Vec::new(),
        Some(v) => serde_json::from_value(v).map_err(|_| "invalid intranetDomains")?,
    };
    if !request.is_empty() {
        return Err("unrecognized builtinRules setting".into());
    }
    if !intranet.iter().all(|s| valid_suffix(s)) {
        return Err("invalid intranet domain".into());
    }
    // Only Apple's block is composed here (the router writes its own); never
    // drop a list silently.
    if platform != Platform::Apple && !intranet.is_empty() {
        return Err("intranetDomains unsupported on this platform".into());
    }
    let rules = root
        .get("rules")
        .and_then(Value::as_str)
        .ok_or("missing rules")?;
    let composed = compose(rules, platform, &intranet);
    root.insert("rules".into(), Value::String(composed));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Exit, Flow, Policy};
    use serde_json::json;

    const LEGACY_SUFFIX: &str = ANDROID_DEFAULT_RULES;

    fn policy(platform: &str, rules: &str) -> Policy {
        let base = "https://github.com/fly-go-run/approute-rules/raw/release/";
        let sets = json!([
            {"name":"geosite-cn","url":format!("{base}geosite/cn.txt"),"behavior":"domain","format":"text"},
            {"name":"geoip-cn","url":format!("{base}geoip/cn.txt"),"behavior":"ipcidr","format":"text"}]);
        let cfg = json!({"version":1,"appProfile":{"version":1,"ruleSets":sets},
            "shareLinks":"socks5://127.0.0.1:1#example",
            "builtinRules":{"platform":platform},
            "rules":rules});
        Policy::compile(&cfg.to_string()).unwrap()
    }

    fn route(p: &Policy, host: &str, port: u16, udp: bool) -> Exit {
        route_as(p, host, port, udp, false)
    }

    fn route_as(p: &Policy, host: &str, port: u16, udp: bool, strict: bool) -> Exit {
        p.routed(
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
    }

    #[test]
    fn apple_output_matches_the_previous_swift_composition() {
        // Generated from RustBuiltinRules.compose (rust-core/apple/RustInput.swift)
        // before it moved here, including texts that hold Android's legacy block.
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../tests/builtin_apple_golden.json")).unwrap();
        assert!(cases.len() >= 11);
        assert!(cases
            .iter()
            .any(|c| c["rules"].as_str().unwrap().contains(LEGACY_ANDROID_LAN)));
        for case in cases {
            let domains: Vec<String> =
                serde_json::from_value(case["intranetDomains"].clone()).unwrap();
            let rules = case["rules"].as_str().unwrap();
            assert_eq!(
                compose(rules, Platform::Apple, &domains),
                case["expected"].as_str().unwrap(),
                "{rules:?}"
            );
            let mut root = json!({"rules":rules,
                "builtinRules":{"platform":"apple","intranetDomains":domains}});
            assert!(apply(root.as_object_mut().unwrap()).unwrap());
            assert_eq!(root, json!({"rules":case["expected"]}));
        }
    }

    #[test]
    fn android_and_router_get_only_the_lan_block() {
        for platform in [Platform::Android, Platform::Router] {
            let composed = compose("DOMAIN,a.test,REJECT\nMATCH,DIRECT", platform, &[]);
            let lan: Vec<String> = lan_rules().collect();
            let lines: Vec<&str> = composed.split('\n').collect();
            assert_eq!(
                lines[..lan.len()],
                lan.iter().map(String::as_str).collect::<Vec<_>>()[..]
            );
            assert_eq!(lines[lan.len()..], ["DOMAIN,a.test,REJECT", "MATCH,DIRECT"]);
            assert!(!composed.contains("captive.apple.com") && !composed.contains("IN-NAME"));
        }
    }

    #[test]
    fn lan_wins_over_a_user_reject_on_every_platform() {
        for platform in ["apple", "android", "router"] {
            let p = policy(
                platform,
                "IP-CIDR,10.8.0.0/16,REJECT,no-resolve\nMATCH,REJECT",
            );
            for udp in [false, true] {
                for (host, port) in [
                    ("10.8.0.4", 8080),
                    ("169.254.1.1", 8080),
                    ("224.0.0.251", 5353),
                    ("255.255.255.255", 67),
                    ("fe80::1", 8080),
                    ("fd12::1", 8080),
                ] {
                    assert!(
                        matches!(route(&p, host, port, udp), Exit::Direct),
                        "{platform} {host}"
                    );
                    assert!(lan_rule(host.parse().unwrap(), port).is_some());
                }
                // Not local: the user's rules decide.
                assert!(
                    matches!(route(&p, "172.32.0.1", 8080, udp), Exit::Reject),
                    "{platform}"
                );
            }
        }
    }

    #[test]
    fn lan_block_leaves_dns_and_the_tailnet_to_the_rules() {
        for platform in ["apple", "android", "router"] {
            let p = policy(platform, "MATCH,REJECT");
            for udp in [false, true] {
                assert!(
                    matches!(route(&p, "192.168.1.1", 53, udp), Exit::Reject),
                    "{platform}"
                );
                assert!(
                    matches!(route(&p, "192.168.1.1", 54, udp), Exit::Direct),
                    "{platform}"
                );
                // No tailnet bridge here, so the tailnet ULA reaches the rules.
                assert!(
                    matches!(route(&p, "fd7a:115c:a1e0::1", 443, udp), Exit::Reject),
                    "{platform}"
                );
                assert!(
                    matches!(route(&p, "fd7a:115c:a1e1::1", 443, udp), Exit::Direct),
                    "{platform}"
                );
            }
        }
    }

    #[test]
    fn strict_flows_reach_the_local_network_but_not_a_protected_destination() {
        for platform in ["apple", "android", "router"] {
            for global in [false, true] {
                let cfg = json!({"version":1,"strict":global,
                    "strictDestinations":{"cidrs":["192.168.9.0/24"],"domains":["nas.test"]},
                    "builtinRules":{"platform":platform},"rules":"MATCH,REJECT"});
                let p = Policy::compile(&cfg.to_string()).unwrap();
                for udp in [false, true] {
                    for strict in [false, true] {
                        let at = |host, port| route_as(&p, host, port, udp, strict);
                        assert!(
                            matches!(at("192.168.1.10", 443), Exit::Direct),
                            "{platform}"
                        );
                        assert!(matches!(at("fe80::1", 443), Exit::Direct), "{platform}");
                        assert!(matches!(at("192.168.9.9", 443), Exit::StrictDenied));
                        assert!(matches!(at("192.168.1.10", 53), Exit::Reject));
                        // A protected name is refused at its own LAN address too.
                        let named = p
                            .routed_at(
                                &Flow {
                                    host: "nas.test",
                                    port: 443,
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
                                Some("192.168.1.20".parse().unwrap()),
                            )
                            .0;
                        assert!(matches!(named, Exit::StrictDenied), "{platform}");
                    }
                }
            }
        }
    }

    #[test]
    fn an_ipv4_mapped_strict_range_guards_both_forms() {
        for cidr in ["::ffff:192.168.9.0/120", "192.168.9.0/24"] {
            let cfg = json!({"version":1,"strictDestinations":{"cidrs":[cidr]},
                "builtinRules":{"platform":"router"},"rules":"MATCH,DIRECT"});
            let p = Policy::compile(&cfg.to_string()).unwrap();
            for host in ["::ffff:192.168.9.9", "192.168.9.9"] {
                for strict in [false, true] {
                    let at = route_as(&p, host, 443, false, strict);
                    assert!(matches!(at, Exit::StrictDenied), "{cidr} {host}");
                }
            }
            assert!(matches!(
                route(&p, "::ffff:192.168.1.1", 443, false),
                Exit::Direct
            ));
        }
        // Rule IP-CIDR keeps its own semantics: a mapped range is IPv6 there.
        let cfg = json!({"version":1,
            "rules":"IP-CIDR6,::ffff:192.168.9.0/120,REJECT,no-resolve\nMATCH,DIRECT"});
        let p = Policy::compile(&cfg.to_string()).unwrap();
        assert!(matches!(
            route(&p, "::ffff:192.168.9.9", 443, false),
            Exit::Reject
        ));
        assert!(matches!(route(&p, "192.168.9.9", 443, false), Exit::Direct));
    }

    #[test]
    fn ipv4_mapped_destinations_get_the_block_by_their_ipv4_address() {
        for platform in ["apple", "android", "router"] {
            let p = policy(platform, "MATCH,REJECT");
            for udp in [false, true] {
                for strict in [false, true] {
                    let at = |host, port| route_as(&p, host, port, udp, strict);
                    assert!(matches!(at("::ffff:192.168.1.1", 8080), Exit::Direct));
                    assert!(matches!(at("::ffff:10.8.0.4", 8080), Exit::Direct));
                    assert!(matches!(at("::ffff:192.168.1.1", 53), Exit::Reject));
                    assert!(matches!(at("::ffff:8.8.8.8", 443), Exit::Reject));
                }
            }
        }
        // Other IP rules keep matching a mapped address as IPv6.
        let cfg = json!({"version":1,
            "rules":"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\nMATCH,REJECT"});
        let p = Policy::compile(&cfg.to_string()).unwrap();
        assert!(matches!(
            route(&p, "192.168.1.1", 8080, false),
            Exit::Direct
        ));
        assert!(matches!(
            route(&p, "::ffff:192.168.1.1", 8080, false),
            Exit::Reject
        ));
    }

    #[test]
    fn address_matcher_uses_the_rule_table() {
        for (ip, range) in [
            ("10.255.0.1", Some("10.0.0.0/8")),
            ("172.31.255.254", Some("172.16.0.0/12")),
            ("172.32.0.1", None),
            ("::ffff:192.168.1.1", Some("192.168.0.0/16")),
            ("169.254.0.1", Some("169.254.0.0/16")),
            ("239.255.255.250", Some("224.0.0.0/4")),
            ("255.255.255.255", Some("255.255.255.255/32")),
            ("255.255.255.254", None),
            ("fe80::1", Some("fe80::/10")),
            ("fd00::1", Some("fc00::/7")),
            ("fd7a:115c:a1e0::1", None),
            ("ff02::fb", Some("ff00::/8")),
            ("100.64.0.1", None),
            ("8.8.8.8", None),
            ("2001:db8::1", None),
        ] {
            assert_eq!(lan_range(ip.parse().unwrap()), range, "{ip}");
        }
        assert_eq!(lan_rule("192.168.1.1".parse().unwrap(), 53), None);
        assert_eq!(
            lan_rule("fd00::1".parse().unwrap(), 443).unwrap(),
            lan_rules().nth(7).unwrap()
        );
    }

    #[test]
    fn legacy_android_block_is_dropped_only_where_the_old_code_wrote_it() {
        let block = LEGACY_ANDROID_LAN;
        let default = format!("{block}\n{LEGACY_SUFFIX}");
        assert_eq!(strip_legacy_lan(&default).as_deref(), Some(LEGACY_SUFFIX));
        assert_eq!(strip_legacy_lan(LEGACY_SUFFIX), None);
        let upgraded = format!("IP-CIDR,10.0.0.0/16,REJECT,no-resolve\n{block}\n{LEGACY_SUFFIX}\n");
        assert_eq!(
            strip_legacy_lan(&upgraded).unwrap(),
            format!("IP-CIDR,10.0.0.0/16,REJECT,no-resolve\n{LEGACY_SUFFIX}\n")
        );
        // An owner copy and the old built-in: only the built-in goes, and once.
        let twice = format!("{block}\n{block}\n{LEGACY_SUFFIX}");
        let once = strip_legacy_lan(&twice).unwrap();
        assert_eq!(once, default);
        assert_eq!(
            compose(&twice, Platform::Android, &[]),
            format!("{}\n{once}", lan_rules().collect::<Vec<_>>().join("\n"))
        );
        for variant in [
            format!("{block}\nMATCH,DIRECT"),
            format!("{block}\nDOMAIN,x.test,REJECT\n{LEGACY_SUFFIX}"),
            format!(
                "{block}\n{}",
                LEGACY_SUFFIX.replace("MATCH,节点选择", "MATCH,DIRECT")
            ),
            format!("x{block}\n{LEGACY_SUFFIX}"),
            block.replace("10.0.0.0/8,DIRECT,no-resolve", "10.0.0.0/8,DIRECT")
                + "\n"
                + LEGACY_SUFFIX,
            "MATCH,DIRECT".into(),
            String::new(),
        ] {
            assert_eq!(strip_legacy_lan(&variant), None, "{variant:?}");
            assert_eq!(
                compose(&variant, Platform::Android, &[]),
                format!("{}\n{variant}", lan_rules().collect::<Vec<_>>().join("\n"))
            );
        }
        // Never on other platforms: that text is the owner's.
        for platform in [Platform::Apple, Platform::Router] {
            assert!(compose(&default, platform, &[]).contains(block));
        }
    }

    #[test]
    fn legacy_block_no_longer_overrides_port_53_after_migration() {
        let p = policy(
            "android",
            &format!(
                "IP-CIDR,10.8.0.0/16,REJECT,no-resolve\n{LEGACY_ANDROID_LAN}\n{LEGACY_SUFFIX}"
            ),
        );
        assert!(matches!(route(&p, "10.8.0.4", 8080, false), Exit::Direct));
        // The default MATCH,节点选择 decides LAN DNS now, not the old block.
        assert!(!matches!(route(&p, "192.168.1.1", 53, true), Exit::Direct));
        // An Apple owner's identical lines stay in force.
        let p = policy("apple", &format!("{LEGACY_ANDROID_LAN}\nMATCH,REJECT"));
        assert!(matches!(route(&p, "192.168.1.1", 53, true), Exit::Direct));
    }

    #[test]
    fn request_is_validated() {
        for bad in [
            json!("apple"),
            json!({}),
            json!({"platform":"linux"}),
            json!({"platform":"apple","intranetDomains":["Corp.test"]}),
            json!({"platform":"apple","intranetDomains":["a,b"]}),
            json!({"platform":"apple","intranetDomains":["x),(MATCH"]}),
            json!({"platform":"apple","intranetDomains":["*.corp.test"]}),
            json!({"platform":"apple","intranetDomains":["10.0.0.1"]}),
            json!({"platform":"apple","intranetDomains":["-a.test"]}),
            json!({"platform":"apple","intranetDomains":"corp.test"}),
            json!({"platform":"android","intranetDomains":["corp.test"]}),
            json!({"platform":"router","intranetDomains":["corp.test"]}),
            json!({"platform":"apple","extra":true}),
        ] {
            let mut root = json!({"rules":"MATCH,DIRECT","builtinRules":bad});
            assert!(apply(root.as_object_mut().unwrap()).is_err(), "{bad}");
        }
        let mut root = json!({"builtinRules":{"platform":"android"}});
        assert!(apply(root.as_object_mut().unwrap()).is_err());
        let mut plain = json!({"rules":"MATCH,DIRECT"});
        assert!(!apply(plain.as_object_mut().unwrap()).unwrap());
        assert_eq!(plain, json!({"rules":"MATCH,DIRECT"}));
        let mut ok = json!({"rules":"MATCH,DIRECT","builtinRules":{"platform":"apple","intranetDomains":["git.internal","xn--fiq228c.test","a_b.corp"]}});
        apply(ok.as_object_mut().unwrap()).unwrap();
        assert!(ok["rules"]
            .as_str()
            .unwrap()
            .contains("(DOMAIN-SUFFIX,xn--fiq228c.test)"));
    }

    #[test]
    fn intranet_rules_reach_non_strict_flows_only_on_apple() {
        let cfg = json!({"version":1,"rules":"MATCH,REJECT",
            "builtinRules":{"platform":"apple","intranetDomains":["corp.example.com"]}});
        let p = Policy::compile(&cfg.to_string()).unwrap();
        assert!(matches!(
            route(&p, "wiki.corp.example.com", 443, false),
            Exit::Direct
        ));
        assert!(matches!(route(&p, "nas.lan", 443, false), Exit::Direct));
        assert!(matches!(route(&p, "example.com", 443, false), Exit::Reject));
    }

    // The Mac app cannot link the core, so it keeps a display copy of these
    // lists. Fail when the copy drifts.
    #[test]
    fn swift_display_copies_match() {
        fn quoted(block: &str) -> Vec<String> {
            block
                .split('"')
                .skip(1)
                .step_by(2)
                .map(str::to_owned)
                .collect()
        }
        fn section<'a>(file: &'a str, start: &str) -> &'a str {
            let from = file.find(start).unwrap_or_else(|| panic!("{start}")) + start.len();
            let len = file[from..].find(']').unwrap();
            &file[from..from + len]
        }
        let swift = include_str!("../../App/Logic/BuiltinDirect.swift");
        let lan: Vec<String> = lan_rules().collect();
        assert_eq!(
            quoted(section(swift, "static let localNetworkRules = [")),
            lan
        );
        assert_eq!(
            quoted(section(swift, "static let captiveHosts = [")),
            CAPTIVE
        );
        let system: Vec<String> = apple_direct().skip(CAPTIVE.len()).collect();
        assert_eq!(quoted(section(swift, "static let systemRules = [")), system);
        assert!(swift.contains(&format!("localNetworkExcluded = \"{TAILNET_ULA}\"")));

        let intranet = include_str!("../../Shared/IntranetDomains.swift");
        assert_eq!(
            quoted(section(intranet, "static let builtin = [")),
            INTRANET
        );
        assert!(intranet.contains("\"AND,((DOMAIN-SUFFIX,\\($0)),(IN-NAME,approute)),DIRECT\""));

        let policy = include_str!("../../Shared/AppPolicy.swift");
        assert!(policy.contains(&format!("static let policyHeader = \"{POLICY_HEADER}\"")));
        assert!(policy.contains(&format!("static let policyFooter = \"{POLICY_FOOTER}\"")));
    }
}
