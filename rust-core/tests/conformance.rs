#![cfg(all(feature = "proxy", unix))]
//! PL1-P0 conformance cases (docs/specs/PL1-platform-capabilities.md).
//!
//! Every routing case in `conformance/cases.json` runs under each `Profile`
//! through the same preview path the hosts use (`ar_core_preview`; here the
//! control channel's `preview` operation, which also takes the address hint
//! of `ar_core_handoff_preview`). The core has no runtime platform switch
//! yet, so a profile differs in the configuration its host composes, in
//! decisions the host takes before the core sees a flow, and in whether the
//! host registers a tailnet bridge. Each piece is read from production code
//! where a Rust test can reach it, and checked against the source otherwise:
//!
//! - Every host names its platform in `builtinRules` and the core puts the
//!   built-in rules in front (src/builtin.rs); `hosts_request_the_builtin_rules`
//!   checks each host sends that request.
//! - Android: the default document from `ar_document`, composed as
//!   RustTunnel.kt and ModuleConfig.kt do (both checked by source).
//! - Apple: the user rules and profile shipped by DefaultProfile.swift (the
//!   tests/fixtures copies, which Tests/ProfileMigrationTests.swift
//!   keeps equal), with no intranet suffixes of the owner's.
//! - Router: use the same compiled gateway preset as the Linux daemon.
//! - Host bypasses (macOS LAN1 hand-off, R66S nftables) are asserted beside
//!   the core verdict, never instead of it.
//!
//! A case may record a known divergence: what a profile does today when that
//! differs from the decided behaviour. The suite asserts it still diverges,
//! so the change that fixes it (named in `fix`) must delete the entry.
//!
//! Not reachable from here:
//! - The sniffing itself (SN1): the cases give the name and address a sniffed
//!   flow carries; src/engine.rs tests drive the sniffer
//!   (`an_address_flow_is_routed_by_the_name_it_carries`,
//!   `a_reload_judges_a_sniffed_flow_by_its_name_and_address`,
//!   `the_macos_path_sniffs_and_replays_too`).
//! - SN1 rule order for the original address: preview takes the address as
//!   a lookup answer, which `no-resolve` IP rules skip, while a sniffed flow
//!   at run time (`Policy::routed_at`) lets them see it. src/policy.rs
//!   `a_sniffed_flow_keeps_rule_order_for_its_own_address` asserts both.
//! - Class C resilience: `resilience_under_every_profile` checks
//!   conformance/resilience.json against `Platform::for_target`, and the
//!   live DNS checks run a core with each profile's `Platform` on this host.
//! - PL2 M4 network events: `network_events_under_every_profile` runs
//!   conformance/network.json on a core with each profile's `Platform`;
//!   `hosts_send_the_network_levels` checks each host's classification by
//!   source, and the hosts' own tests check it by behaviour.
//! - Class B tuning: `budget_under_every_profile` checks every column of
//!   conformance/budget.json against `Platform::for_target`; src/ unit
//!   tests check the code reads the instance's `Budget`.
use approute_rust::{
    platform::{Platform, Target},
    Core,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    ffi::{c_char, c_void, CStr, CString},
    fmt,
    net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    sync::OnceLock,
    time::{Duration, Instant},
};

const RUST_INPUT: &str = include_str!("../apple/RustInput.swift");
const MAC_CORE_SWIFT: &str = include_str!("../../TransparentProxy/RustEmbeddedCore.swift");
const IOS_SOURCES_SWIFT: &str = include_str!("../../iOS/PacketTunnel/IOSRustSources.swift");
const APP_POLICY_SWIFT: &str = include_str!("../../Shared/AppPolicy.swift");
const APPLE_RULES: &str = include_str!("fixtures/default_rules.txt");
const APPLE_PROFILE: &str = include_str!("fixtures/default_profile.json");
const RUST_TUNNEL_KT: &str =
    include_str!("../../Android/app/src/main/java/org/approute/android/RustTunnel.kt");
const MODULE_CONFIG_KT: &str =
    include_str!("../../Android/app/src/main/java/org/approute/android/ModuleConfig.kt");
const ROUTER_CONFIG: &str = include_str!("../src/router/config.rs");
const MAC_NETWORK_SWIFT: &str = include_str!("../../TransparentProxy/Logic/NetworkChange.swift");
const IOS_TUNNEL_SWIFT: &str =
    include_str!("../../iOS/PacketTunnel/RustPacketTunnelProvider.swift");
const IOS_POLICY_SWIFT: &str = include_str!("../../iOS/Shared/IOSRuntimePolicy.swift");
const TUNNEL_NETWORK_KT: &str =
    include_str!("../../Android/app/src/main/java/org/approute/android/TunnelNetwork.kt");
const ROUTER_MONITOR: &str = include_str!("../src/router/monitor.rs");

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Profile {
    Macos,
    Ios,
    Android,
    Router,
}

impl Profile {
    const ALL: [Profile; 4] = [Self::Macos, Self::Ios, Self::Android, Self::Router];

    fn key(self) -> &'static str {
        self.target().key()
    }

    fn target(self) -> Target {
        match self {
            Self::Macos => Target::Macos,
            Self::Ios => Target::Ios,
            Self::Android => Target::Android,
            Self::Router => Target::Router,
        }
    }

    /// Apple hosts register a tsnet dialer (`ArCoreOptions.tailnet_dial` of
    /// `ar_core_start`). Android has none; R66S runs tailscaled
    /// outside approuted.
    fn tailnet(self) -> bool {
        matches!(self, Self::Macos | Self::Ios)
    }

    /// The `builtinRules` request the host sends with the rules.
    fn builtin(self) -> Value {
        match self {
            // RustBuiltinRules.request(domains:), no suffixes of the owner's.
            Self::Macos | Self::Ios => json!({"platform":"apple","intranetDomains":[]}),
            Self::Android => json!({"platform":"android"}),
            Self::Router => json!({"platform":"router"}),
        }
    }

    /// The rule text the host hands the core for the user's lines and mode;
    /// the core adds the built-in rules (`builtin`).
    fn compose(self, user: &[String], mode: Mode) -> String {
        let mut lines: Vec<String> = Vec::new();
        match self {
            // No app policies: the user rules area, which
            // OutboundMode.rules(stored:) replaces in 全局 and 直连.
            Self::Macos | Self::Ios => match mode.matched() {
                None => {
                    lines.extend(user.iter().cloned());
                    lines.push(APPLE_RULES.trim_end().to_owned());
                }
                Some(m) => {
                    let (header, footer) = apple_mode_markers();
                    lines.extend([header, format!("MATCH,{m}"), footer]);
                }
            },
            // RustTunnel.kt: RULE passes the document's rules, which modules
            // and the user's own lines precede (ModuleConfig.kt); the other
            // modes replace the whole text.
            Self::Android => match mode.matched() {
                None => {
                    lines.extend(user.iter().cloned());
                    lines.push(android_document().0.clone());
                }
                Some(m) => lines.push(format!("MATCH,{m}")),
            },
            // router::config::Config::compile: intranet block, device and
            // strict-destination lines (none here), then the mode's lines.
            Self::Router => {
                let r = router_source();
                lines.extend(r.intranet.iter().map(|s| intranet_rule(s)));
                match mode.matched() {
                    None => {
                        lines.extend(user.iter().cloned());
                        lines.push(r.default_rules.clone());
                    }
                    Some(m) => lines.push(format!("MATCH,{m}")),
                }
            }
        }
        lines.join("\n")
    }

    fn app_profile(self) -> Value {
        match self {
            Self::Macos | Self::Ios => serde_json::from_str(APPLE_PROFILE).unwrap(),
            Self::Android => android_document().1.clone(),
            Self::Router => {
                let r = router_source();
                json!({"version":1,"ruleSets":r.rule_sets})
            }
        }
    }

    /// Whether the host sends the flow direct before the core sees it:
    /// the macOS extension's LAN1 hand-off, the R66S firewall's bypass sets
    /// (a SOCKS client of approuted is not behind them).
    fn host_direct(self, flow: &FlowSpec) -> bool {
        let table = match self {
            Self::Macos => include_str!("conformance/macos-host-direct.txt"),
            Self::Router => include_str!("conformance/router-host-direct.txt"),
            Self::Ios | Self::Android => return false,
        };
        let Ok(mut ip) = flow.host.parse::<IpAddr>() else {
            return false;
        };
        // LocalNetwork.swift judges an IPv4-mapped address as the IPv4 one;
        // nftables matches the address family as given.
        if self == Self::Macos {
            ip = ip.to_canonical();
        }
        let (mut hit, mut carved) = (false, false);
        for line in fixture(table).lines() {
            match line.split_once(' ').unwrap() {
                ("not", cidr) => carved |= in_cidr(ip, cidr),
                ("tcp", cidr) => hit |= flow.network == "tcp" && in_cidr(ip, cidr),
                ("any", cidr) => hit |= in_cidr(ip, cidr),
                _ => panic!("bad host table line {line}"),
            }
        }
        hit && !carved && (self == Self::Router || flow.port != 53)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

// ---- production sources ----

/// The text between `start` and the next `end`, or a panic naming the
/// marker: a changed source must change this extractor with it.
fn between<'a>(src: &'a str, start: &str, end: &str) -> &'a str {
    let from = src
        .find(start)
        .unwrap_or_else(|| panic!("source changed: {start}"))
        + start.len();
    let len = src[from..]
        .find(end)
        .unwrap_or_else(|| panic!("source changed: {end}"));
    &src[from..from + len]
}

fn quoted(src: &str) -> Vec<String> {
    src.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

fn requires(src: &str, snippets: &[&str]) {
    for s in snippets {
        assert!(src.contains(s), "source changed: {s}");
    }
}

fn intranet_rule(suffix: &str) -> String {
    format!("AND,((DOMAIN-SUFFIX,{suffix}),(IN-NAME,approute)),DIRECT")
}

fn apple_mode_markers() -> (String, String) {
    let header = quoted(between(APP_POLICY_SWIFT, "static let blockHeader = ", "\n"));
    let footer = quoted(between(APP_POLICY_SWIFT, "static let blockFooter = ", "\n"));
    (header[0].clone(), footer[0].clone())
}

/// Android's default document as the app creates it, through the
/// production document operations: (rules, app profile).
fn android_document() -> &'static (String, Value) {
    static DOC: OnceLock<(String, Value)> = OnceLock::new();
    DOC.get_or_init(|| {
        requires(
            RUST_TUNNEL_KT,
            &[
                r#"Mode.RULE -> d.getString("rules")"#,
                r#"Mode.GLOBAL -> ProxyDefaults.MATCH_GLOBAL"#,
                r#"Mode.DIRECT -> ProxyDefaults.MATCH_DIRECT"#,
            ],
        );
        requires(
            MODULE_CONFIG_KT,
            &[r#"d.put("rules", lines.joinToString("\n") + "\n" + d.getString("rules"))"#],
        );
        // A subscription is the first edit a new document takes; the call
        // validates the URL only and never fetches it.
        let raw = document("subscribe", "", "https://sub.example.test/list");
        let mut doc = serde_json::from_str::<Value>(&raw).unwrap()["document"].take();
        let rules = doc["rules"].as_str().unwrap().to_owned();
        let mut profile = doc["profile"].take();
        profile["subscriptions"] = json!([]);
        (rules, profile)
    })
}

fn document(op: &str, doc: &str, raw: &str) -> String {
    extern "C" {
        fn ar_document(
            op: *const c_char,
            doc: *const c_char,
            raw: *const c_char,
            pass: *const c_char,
            extra: *const c_char,
            version: *const c_char,
        ) -> *mut c_char;
        fn ar_string_free(value: *mut c_char);
    }
    let [op, doc, raw, empty] = [op, doc, raw, ""].map(|s| CString::new(s).unwrap());
    unsafe {
        let out = ar_document(
            op.as_ptr(),
            doc.as_ptr(),
            raw.as_ptr(),
            empty.as_ptr(),
            empty.as_ptr(),
            empty.as_ptr(),
        );
        assert!(!out.is_null(), "ar_document failed");
        let text = CStr::from_ptr(out).to_str().unwrap().to_owned();
        ar_string_free(out);
        text
    }
}

struct RouterSource {
    default_rules: String,
    rule_sets: Vec<Value>,
    intranet: Vec<String>,
}

/// Read the production preset without parsing Rust source or reimplementing URLs.
fn router_source() -> &'static RouterSource {
    static SRC: OnceLock<RouterSource> = OnceLock::new();
    SRC.get_or_init(|| {
        requires(
            ROUTER_CONFIG,
            &[
                "lines.push(crate::defaults::MATCH_GLOBAL.into())",
                "lines.push(crate::defaults::MATCH_DIRECT.into())",
                "lines.push(crate::defaults::GATEWAY.rules.into())",
                "crate::defaults::GATEWAY.sets()",
                "crate::builtin::intranet_rule(suffix)",
            ],
        );
        let preset = approute_rust::platform::gateway_preset();
        RouterSource {
            default_rules: preset.rules.to_owned(),
            rule_sets: preset.sets,
            intranet: preset.intranet.iter().map(|s| s.to_string()).collect(),
        }
    })
}

/// Each host hands the core its platform; RustInput.swift builds Apple's.
#[test]
fn hosts_request_the_builtin_rules() {
    requires(
        RUST_INPUT,
        &[r#"["platform": "apple", "intranetDomains": domains]"#],
    );
    requires(
        MAC_CORE_SWIFT,
        &[r#""rules":input.rules, "builtinRules":RustBuiltinRules.request(domains: domains),"#],
    );
    requires(
        IOS_SOURCES_SWIFT,
        &[r#""rules": rules, "builtinRules": RustBuiltinRules.request(domains: domains),"#],
    );
    requires(
        RUST_TUNNEL_KT,
        &[r#".put("builtinRules",JSONObject().put("platform","android"))"#],
    );
    requires(
        ROUTER_CONFIG,
        &[r#"json!({"version":1,"builtinRules":{"platform":"router"},"#],
    );
}

/// The host bypass tables, regenerated from LocalNetwork.swift and
/// deploy/linux/openwrt/nftables.sh.
#[test]
fn host_tables_match_sources() {
    const LOCAL_NETWORK: &str = include_str!("../../TransparentProxy/Logic/LocalNetwork.swift");
    const NFTABLES: &str = include_str!("../../deploy/linux/openwrt/nftables.sh");
    requires(
        LOCAL_NETWORK,
        &[
            "static let ranges = ProxyDefaults.lan",
            "static let excluded = [ProxyDefaults.tailnet]",
        ],
    );
    let defaults = include_str!("../../Shared/ProxyDefaults.swift");
    let ranges = quoted(between(defaults, "static let lan = [", "]"));
    let link = quoted(between(
        LOCAL_NETWORK,
        "static let linkScopedRanges = [",
        "]",
    ));
    let mut macos: Vec<String> = ranges
        .iter()
        .filter(|r| !link.contains(r))
        .map(|r| format!("tcp {r}"))
        .collect();
    macos.extend(link.iter().map(|r| format!("any {r}")));
    macos.extend(
        quoted(between(defaults, "static let tailnet = ", "\n"))
            .iter()
            .map(|r| format!("not {r}")),
    );
    let table = |text: &str| {
        let mut lines: Vec<String> = fixture(text).lines().map(str::to_owned).collect();
        lines.sort();
        lines
    };
    macos.sort();
    assert_eq!(
        table(include_str!("conformance/macos-host-direct.txt")),
        macos,
        "LocalNetwork.swift changed: update macos-host-direct.txt"
    );
    requires(
        NFTABLES,
        &[
            "ip daddr != @bypass_v4 meta l4proto { tcp, udp } th dport 53 redirect",
            "\t\tip daddr @bypass_v4 return",
        ],
    );
    let mut router: Vec<String> = ["set bypass_v4 {", "set bypass_v6 {"]
        .iter()
        .flat_map(|set| {
            between(NFTABLES, set, "}")
                .split_once("elements = {")
                .unwrap_or_else(|| panic!("source changed: {set}"))
                .1
                .split([',', '\n'])
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(|e| format!("any {e}"))
                .collect::<Vec<_>>()
        })
        .collect();
    router.sort();
    assert_eq!(
        table(include_str!("conformance/router-host-direct.txt")),
        router,
        "nftables.sh bypass sets changed: update router-host-direct.txt"
    );
}

#[test]
fn production_sources_parse() {
    let r = router_source();
    assert!(r.default_rules.ends_with("MATCH,节点选择"));
    assert_eq!(r.rule_sets.len(), 7);
    assert!(r.intranet.contains(&"localdomain".to_owned()));
    let (rules, profile) = android_document();
    assert!(rules.ends_with("MATCH,节点选择"));
    assert!(profile["ruleSets"]
        .as_array()
        .is_some_and(|s| !s.is_empty()));
    assert!(apple_mode_markers().0.starts_with("# "));
}

/// Apple inputs are the fixtures verified by ProfileMigrationTests, Android
/// comes from the production document ABI and Linux uses the compiled preset.
#[test]
fn presets_agree_on_providers_and_defaults_but_keep_explicit_modes() {
    let grouped = Profile::Macos.app_profile();
    let common = grouped["ruleSets"].as_array().unwrap();
    for profile in Profile::ALL {
        let user = "DOMAIN,custom.example,REJECT".to_owned();
        let rules = profile.compose(std::slice::from_ref(&user), Mode::Rule);
        assert!(
            rules.ends_with("RULE-SET,geoip-cn,DIRECT\nMATCH,节点选择"),
            "{profile}"
        );
        assert!(rules.find(&user).unwrap() < rules.find("RULE-SET,geoip-cn,").unwrap());
        let input = profile.app_profile();
        for set in input["ruleSets"].as_array().unwrap() {
            let reference = common.iter().find(|s| s["name"] == set["name"]).unwrap();
            assert_eq!(set, reference, "{profile}");
        }
        for mode in [Mode::Global, Mode::Direct] {
            let explicit = profile.compose(std::slice::from_ref(&user), mode);
            assert!(!explicit.contains("RULE-SET,geoip-cn,"));
            assert!(!explicit.contains(&user));
            assert!(explicit
                .lines()
                .any(|line| line == format!("MATCH,{}", mode.matched().unwrap())));
        }
    }
}

fn host_route() -> Route {
    Route {
        outcome: "direct".into(),
        exit: "DIRECT".into(),
        rule: "HOST".into(),
    }
}

fn fixture(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let (net, bits) = cidr.split_once('/').unwrap();
    let bits: u32 = bits.parse().unwrap();
    match (ip, net.parse::<IpAddr>().unwrap()) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    Rule,
    Global,
    Direct,
}
impl Mode {
    /// The single MATCH target that replaces the user rules area.
    fn matched(self) -> Option<&'static str> {
        match self {
            Self::Rule => None,
            Self::Global => Some("节点选择"),
            Self::Direct => Some("DIRECT"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FlowSpec {
    /// An address, a name, or `fake:<name>` for the fake IP the core's own
    /// DNS hands out for that name.
    host: String,
    port: u16,
    #[serde(default = "tcp")]
    network: String,
    /// The address a flow carrying a name connected to (a sniffed or
    /// hinted flow).
    ip: Option<String>,
    #[serde(default)]
    process: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    strict: bool,
}
fn tcp() -> String {
    "tcp".into()
}

/// Outcome as `ar_core_preview` reports it, the final hop of the candidate
/// chain, and the matched rule's type (with its payload unless the payload
/// is a nested condition).
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    outcome: String,
    exit: String,
    rule: String,
}
impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} via {} [{}]", self.outcome, self.exit, self.rule)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Override {
    expect: Route,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Divergence {
    today: Route,
    fix: String,
    note: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Case {
    name: String,
    note: String,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    select: BTreeMap<String, String>,
    /// Overrides the profile's tailnet bridge, e.g. to judge the rules alone.
    tailnet: Option<bool>,
    flow: FlowSpec,
    /// The core's verdict, on every profile unless overridden.
    expect: Route,
    #[serde(default)]
    profiles: BTreeMap<Profile, Override>,
    #[serde(default)]
    divergence: BTreeMap<Profile, Divergence>,
    /// Profiles whose host sends this flow direct before the core sees it.
    #[serde(default)]
    host_direct: Vec<Profile>,
}

fn config(profile: Profile, rules: &str) -> String {
    json!({
        "version": 1,
        // Loopback discard port: previews never dial.
        "nodes": [{"name":"proxy-a","type":"socks5","server":"127.0.0.1","port":9}],
        // The app profile adds the built-in 自动选择 and 节点选择 groups.
        // Every rule set it names has a bundled snapshot: nothing is fetched.
        "appProfile": profile.app_profile(),
        "rules": rules,
        "builtinRules": profile.builtin(),
        // The fake-IP range Android passes; Apple and the router use the
        // same pool size.
        "dns": {"fakeIpRange":"198.18.0.1/16","tunServers":["198.18.0.2"]},
    })
    .to_string()
}

type Dial = extern "C" fn(u64, *const c_char, u16, i32) -> i32;
type Dns = extern "C" fn(u64, *const u8, i32, *mut u8, i32) -> i32;
/// `ArCoreOptions` of include/approute_rust.h.
#[repr(C)]
struct ArCoreOptions {
    struct_size: u32,
    flags: u32,
    home: *const c_char,
    sources: *const c_void,
    tailnet: u64,
    tailnet_dial: Option<Dial>,
    tailnet_dns: Option<Dns>,
    line_probe: Option<extern "C" fn(u32, u16, u8, *mut u8, i32) -> i32>,
}
extern "C" {
    fn ar_core_start(json: *const c_char, options: *const ArCoreOptions) -> *mut c_void;
}
extern "C" fn no_dial(_: u64, _: *const c_char, _: u16, _: i32) -> i32 {
    -1
}
extern "C" fn no_dns(_: u64, _: *const u8, _: i32, _: *mut u8, _: i32) -> i32 {
    -1
}

/// Starts a core as the host would. A tailnet bridge can only come from a
/// native host callback, as every host passes it to `ar_core_start`.
fn start(cfg: String, tailnet: bool) -> Box<Core> {
    if !tailnet {
        return Box::new(Core::start(&cfg).unwrap_or_else(|e| panic!("{e}")));
    }
    let text = CString::new(cfg.clone()).unwrap();
    let options = ArCoreOptions {
        struct_size: std::mem::size_of::<ArCoreOptions>() as u32,
        flags: 0,
        home: std::ptr::null(),
        sources: std::ptr::null(),
        tailnet: 1,
        tailnet_dial: Some(no_dial),
        tailnet_dns: Some(no_dns),
        line_probe: None,
    };
    let core = unsafe { ar_core_start(text.as_ptr(), &options) };
    if core.is_null() {
        panic!("host configure: {:?}", Core::validate(&cfg));
    }
    // Allocated by this crate as a Box<Core>; dropping it is ar_core_stop.
    unsafe { Box::from_raw(core.cast::<Core>()) }
}

/// The fake address the core's DNS answers for `name`.
fn fake_ip(core: &Core, name: &str) -> String {
    let answer = core
        .local_dns(&dns_question(0x5a5a, name))
        .unwrap()
        .expect("fake-IP answer");
    let p = simple_dns::Packet::parse(&answer).unwrap();
    match &p.answers[0].rdata {
        simple_dns::rdata::RData::A(a) => Ipv4Addr::from(a.address).to_string(),
        _ => panic!("no A record for {name}"),
    }
}

fn preview(core: &Core, flow: &FlowSpec) -> Route {
    let host = match flow.host.strip_prefix("fake:") {
        Some(name) => fake_ip(core, name),
        None => flow.host.clone(),
    };
    let mut req = json!({"op":"preview","host":host,"port":flow.port,"network":flow.network,
        "process":flow.process,"path":flow.path,"user":flow.user,"strict":flow.strict});
    if let Some(ip) = &flow.ip {
        req["ip"] = json!(ip);
    }
    let raw = core
        .control(&req.to_string())
        .unwrap_or_else(|e| panic!("preview {host}:{}: {e}", flow.port));
    let v: Value = serde_json::from_str(&raw).unwrap();
    let kind = v["rule"].as_str().unwrap_or_default();
    let rule = match v["payload"].as_str() {
        _ if kind.is_empty() => "-".to_owned(),
        Some(p) if !p.starts_with('(') => format!("{kind},{p}"),
        _ => kind.to_owned(),
    };
    Route {
        outcome: v["outcome"].as_str().unwrap_or_default().to_owned(),
        exit: v["candidateChain"]
            .as_array()
            .and_then(|c| c.last())
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        rule,
    }
}

fn core_route(profile: Profile, case: &Case) -> Route {
    let rules = profile.compose(&case.rules, case.mode);
    let core = start(
        config(profile, &rules),
        case.tailnet.unwrap_or(profile.tailnet()),
    );
    for (group, member) in &case.select {
        core.select(group, member).unwrap();
    }
    preview(&core, &case.flow)
}

#[test]
fn routing_cases_under_every_profile() {
    let started = Instant::now();
    let cases = cases();
    let print = std::env::var_os("CONFORMANCE_PRINT").is_some();
    let mut failures = Vec::new();
    let mut known = Vec::new();
    let mut bypassed = Vec::new();
    for case in &cases {
        for profile in Profile::ALL {
            let label = format!("{} / {profile}", case.name);
            let expected = case
                .profiles
                .get(&profile)
                .map_or(&case.expect, |o| &o.expect);
            let actual = core_route(profile, case);
            let host = profile.host_direct(&case.flow);
            if print {
                eprintln!(
                    "{label}: {actual}{}",
                    if host { " (host: direct)" } else { "" }
                );
            }
            if host != case.host_direct.contains(&profile) {
                failures.push(format!(
                    "{label}: host bypass is {host}, hostDirect says otherwise"
                ));
            }
            if host && actual != host_route() && actual.outcome != "direct" {
                bypassed.push(format!(
                    "{label}: host sends it direct, the core says {actual}"
                ));
            }
            match case.divergence.get(&profile) {
                None if actual == *expected => {}
                None => failures.push(format!("{label}: expected {expected}, got {actual}")),
                Some(d) if actual == *expected => failures.push(format!(
                    "{label}: divergence fixed ({}); delete it from cases.json",
                    d.fix
                )),
                Some(d) if actual == d.today => known.push(format!(
                    "{label} [{}]: decided {expected}, today {actual} ({})",
                    d.fix, d.note
                )),
                Some(d) => failures.push(format!(
                    "{label}: expected {expected} (today recorded as {}), got {actual}",
                    d.today
                )),
            }
        }
    }
    for line in &known {
        eprintln!("known divergence: {line}");
    }
    for line in &bypassed {
        eprintln!("host/core differ: {line}");
    }
    eprintln!(
        "conformance: {} cases x {} profiles, {} known divergences, {} host/core differences, {:?}",
        cases.len(),
        Profile::ALL.len(),
        known.len(),
        bypassed.len(),
        started.elapsed()
    );
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

fn cases() -> Vec<Case> {
    serde_json::from_str(include_str!("conformance/cases.json")).unwrap()
}

#[test]
fn case_file_is_well_formed() {
    let mut names = std::collections::HashSet::new();
    for case in &cases() {
        assert!(
            names.insert(case.name.clone()),
            "duplicate case {}",
            case.name
        );
        assert!(
            !case.note.is_empty(),
            "{}: say why the case exists",
            case.name
        );
        for o in case.profiles.values() {
            assert!(
                !o.reason.is_empty(),
                "{}: override needs a reason",
                case.name
            );
        }
        for (p, d) in &case.divergence {
            assert!(
                d.fix.starts_with("PL1-") || d.fix.starts_with("RR"),
                "{} / {p}: divergence must name the step that fixes it",
                case.name
            );
            assert!(!d.note.is_empty());
        }
    }
}

// ---- Budget: per-profile tuning (PL1 class B) ----

#[test]
fn budget_under_every_profile() {
    let mut table: Value = serde_json::from_str(include_str!("conformance/budget.json")).unwrap();
    for profile in Profile::ALL {
        let want = table["platforms"][profile.key()].take();
        let b = Platform::for_target(profile.target()).budget;
        let m = b.modules;
        let got = json!({
            "relayChunkBytes": b.relay_chunk_bytes,
            "urlTestIntervalSecs": b.url_test_interval_secs,
            "fallbackIntervalSecs": b.fallback_interval_secs,
            "probeTimeoutSecs": b.probe_timeout.as_secs(),
            "moduleWorkers": m.map(|m| m.workers),
            "moduleFetches": m.map(|m| m.fetches),
            "moduleFetchBodyBytes": m.map(|m| m.fetch_body_bytes),
            "moduleBodyBytes": m.map(|m| m.body_bytes),
            "moduleHeapBytes": m.map(|m| m.heap_bytes),
            "tcpKeepaliveIdleSecs": b.tcp_keepalive_idle_secs,
        });
        assert_eq!(got, want, "{profile}: platform/defaults.rs vs budget.json");
    }
    // The standalone Linux proxy runs with the router's budget.
    assert_eq!(
        Platform::for_target(Target::Linux).budget,
        Platform::for_target(Target::Router).budget
    );
}

// ---- Resilience: per-profile DNS behaviour (PL1 class C) ----

/// Every profile's memory source: only iOS samples its own allowance on top
/// of the host's report (PL1 `HostCaps::memory`).
#[test]
fn memory_source_under_every_profile() {
    for profile in Profile::ALL {
        let sampled = Platform::for_target(profile.target()).memory()
            == approute_rust::platform::MemorySource::Sampled;
        assert_eq!(sampled, resilience(profile).memory_sampling, "{profile}");
    }
}

/// One profile's row of resilience.json.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Resilience {
    direct_retry: bool,
    servfail_transient: bool,
    udp_resend_ms: Option<u64>,
    syn_hold_ms: Option<u64>,
    memory_sampling: bool,
}

/// Every profile's class C switches as its `Platform` sets them.
#[test]
fn resilience_under_every_profile() {
    for profile in Profile::ALL {
        let want = resilience(profile);
        let r = Platform::for_target(profile.target()).resilience;
        let ms = |d: Option<Duration>| d.map(|d| d.as_millis() as u64);
        assert_eq!(r.direct_retry, want.direct_retry, "{profile}: directRetry");
        assert_eq!(
            r.servfail_transient, want.servfail_transient,
            "{profile}: servfailTransient"
        );
        assert_eq!(
            ms(r.udp_resend),
            want.udp_resend_ms,
            "{profile}: udpResendMs"
        );
        assert_eq!(ms(r.syn_hold), want.syn_hold_ms, "{profile}: synHoldMs");
    }
    // The standalone Linux proxy runs with the router's.
    assert_eq!(
        Platform::for_target(Target::Linux).resilience,
        Platform::for_target(Target::Router).resilience
    );
}

fn resilience(profile: Profile) -> Resilience {
    let mut table: Value =
        serde_json::from_str(include_str!("conformance/resilience.json")).unwrap();
    serde_json::from_value(table["profiles"][profile.key()].take()).unwrap()
}

fn dns_question(id: u16, host: &str) -> Vec<u8> {
    use simple_dns::{Name, Packet, Question, CLASS, TYPE};
    let mut q = Packet::new_query(id);
    q.questions.push(Question::new(
        Name::new(host).unwrap(),
        TYPE::A.into(),
        CLASS::IN.into(),
        false,
    ));
    q.build_bytes_vec().unwrap()
}

fn dns_reply(query: &[u8], rcode: simple_dns::RCODE) -> Vec<u8> {
    use simple_dns::{rdata::RData, Packet, ResourceRecord, CLASS};
    let mut p = Packet::parse(query).unwrap().into_reply();
    if rcode == simple_dns::RCODE::NoError {
        let name = p.questions[0].qname.clone();
        p.answers.push(ResourceRecord::new(
            name,
            CLASS::IN,
            60,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        ));
    } else {
        *p.rcode_mut() = rcode;
    }
    p.build_bytes_vec().unwrap()
}

/// Starts a core with `profile`'s `Platform` on a loopback port free for
/// both TCP and UDP and distinct from `avoid`, retrying a few times if
/// another process takes it first.
fn start_on_free_port(profile: Profile, avoid: u16, cfg: impl Fn(u16) -> Value) -> (Core, u16) {
    start_with(Platform::for_target(profile.target()), avoid, cfg)
}

/// `start_on_free_port` with any `Platform`, e.g. one profile's defaults
/// with a single `Resilience` field changed (PL1-P5).
fn start_with(platform: Platform, avoid: u16, cfg: impl Fn(u16) -> Value) -> (Core, u16) {
    for _ in 0..8 {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if port == avoid || UdpSocket::bind(("127.0.0.1", port)).is_err() {
            continue;
        }
        drop(tcp);
        if let Ok(core) = Core::start_for(&cfg(port).to_string(), platform) {
            return (core, port);
        }
    }
    panic!("no free loopback port for TCP and UDP");
}

/// Collects the queries an upstream receives within `window`, then answers
/// the last one with `rcode`.
fn count_queries(server: &UdpSocket, window: Duration, rcode: simple_dns::RCODE) -> usize {
    let mut buf = [0; 1500];
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let Ok((n, client)) = server.recv_from(&mut buf) else {
        return 0;
    };
    let mut last = buf[..n].to_vec();
    let mut count = 1;
    let end = Instant::now() + window;
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        server
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .unwrap();
        match server.recv_from(&mut buf) {
            Ok((n, from)) if from == client => {
                last = buf[..n].to_vec();
                count += 1;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let _ = server.send_to(&dns_reply(&last, rcode), client);
    count
}

/// Live check under every profile: does plain UDP DNS resend a lost query?
#[test]
fn plain_dns_resend_under_every_profile() {
    for profile in Profile::ALL {
        plain_dns_resend(profile);
    }
}

fn plain_dns_resend(profile: Profile) {
    assert_eq!(
        Platform::for_target(profile.target())
            .resilience
            .udp_resend
            .map(|d| d.as_millis() as u64),
        resilience(profile).udp_resend_ms
    );
    plain_dns_resend_with(profile.key(), Platform::for_target(profile.target()));
}

fn plain_dns_resend_with(profile: &str, platform: Platform) {
    let expected = platform.resilience.udp_resend.map(|d| d.as_millis() as u64);
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream = server.local_addr().unwrap();
    let (_core, dns) = start_with(platform, upstream.port(), |port| {
        json!({"version":1,"rules":"MATCH,REJECT",
            "dns":{"listenPort":port,"upstream":upstream.to_string()}})
    });
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    client
        .send_to(&dns_question(7, "resend.test"), ("127.0.0.1", dns))
        .unwrap();
    // Ignore the first query: a resend arrives within the window, or none.
    let window = Duration::from_millis(expected.map_or(900, |ms| ms + 450));
    let count = count_queries(&server, window, simple_dns::RCODE::NoError);
    assert_eq!(
        count,
        if expected.is_some() { 2 } else { 1 },
        "{profile}: upstream queries for one lost UDP question"
    );
    let mut buf = [0; 1500];
    let n = client.recv(&mut buf).unwrap();
    assert_eq!(
        simple_dns::Packet::parse(&buf[..n]).unwrap().rcode(),
        simple_dns::RCODE::NoError
    );
}

/// Live check under every profile: after SERVFAIL, does a direct dial's name
/// lookup ask again?
#[test]
fn direct_lookup_after_servfail_under_every_profile() {
    for profile in Profile::ALL {
        direct_lookup_after_servfail(profile);
    }
}

fn direct_lookup_after_servfail(profile: Profile) {
    let r = resilience(profile);
    let p = Platform::for_target(profile.target()).resilience;
    assert_eq!(
        (p.servfail_transient, p.direct_retry),
        (r.servfail_transient, r.direct_retry)
    );
    direct_lookup_after_servfail_with(profile.key(), Platform::for_target(profile.target()));
}

fn direct_lookup_after_servfail_with(profile: &str, platform: Platform) {
    let r = platform.resilience;
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream = server.local_addr().unwrap();
    let (_core, port) = start_with(platform, upstream.port(), |port| {
        json!({"version":1,"mixedPort":port,"rules":"MATCH,DIRECT",
            "dns":{"upstream":upstream.to_string()}})
    });
    // A DIRECT dial by name resolves through the configured upstream.
    let mut socks = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socks
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let host = b"servfail.test";
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&9u16.to_be_bytes());
    assert_eq!(
        servfail_queries(&mut socks, &req, &server),
        if r.servfail_transient && r.direct_retry {
            2
        } else {
            1
        },
        "{profile}: upstream queries after one SERVFAIL"
    );
}

fn servfail_queries(socks: &mut TcpStream, req: &[u8], server: &UdpSocket) -> usize {
    use std::io::{Read, Write};
    socks.write_all(&[5, 1, 0]).unwrap();
    let mut hello = [0; 2];
    socks.read_exact(&mut hello).unwrap();
    assert_eq!(hello, [5, 0]);
    socks.write_all(req).unwrap();
    // Answer SERVFAIL to every query seen within the window.
    let mut buf = [0; 1500];
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut count = 0;
    let end = Instant::now() + Duration::from_millis(600);
    while let Ok((n, from)) = server.recv_from(&mut buf) {
        count += 1;
        let _ = server.send_to(
            &dns_reply(&buf[..n], simple_dns::RCODE::ServerFailure),
            from,
        );
        let Some(left) = end.checked_duration_since(Instant::now()) else {
            break;
        };
        server
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .unwrap();
    }
    count
}

/// Live check under every profile: a direct dial's lookup is in flight when
/// the host reports the network (iOS and Android send `network` after every
/// path change, a DNS-only refresh bumps the same epoch). The answer that
/// arrives afterwards belongs to the old network and is dropped
/// (`Interrupted`). Does the dial ask again and connect?
#[test]
fn direct_lookup_across_a_network_event_under_every_profile() {
    std::thread::scope(|s| {
        for profile in Profile::ALL {
            s.spawn(move || {
                direct_lookup_across_network_event(
                    profile.key(),
                    Platform::for_target(profile.target()),
                )
            });
        }
    });
}

fn direct_lookup_across_network_event(profile: &str, mut platform: Platform) {
    use std::io::{Read, Write};
    // Only direct_retry is under test. Without `udp_resend` the first
    // lookup's socket sends once, so every later query is a new lookup;
    // telling a resend from one by its random ID would fail 1 in 65536.
    // (A switch to a second upstream at the event cannot separate them
    // either: host-sent upstreams are never loopback.)
    platform.resilience.udp_resend = None;
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream = server.local_addr().unwrap();
    let (core, port) = start_with(platform, upstream.port(), |port| {
        json!({"version":1,"mixedPort":port,"rules":"MATCH,DIRECT",
            "dns":{"upstream":upstream.to_string()}})
    });
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut socks = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socks
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socks.write_all(&[5, 1, 0]).unwrap();
    let mut hello = [0; 2];
    socks.read_exact(&mut hello).unwrap();
    assert_eq!(hello, [5, 0]);
    let host = b"straddle.test";
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&target.local_addr().unwrap().port().to_be_bytes());
    socks.write_all(&req).unwrap();
    // Hold the first answer until the host has reported the network.
    let mut buf = [0; 1500];
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (n, client) = server.recv_from(&mut buf).unwrap();
    let first = buf[..n].to_vec();
    core.control(r#"{"op":"network","online":true,"change":0}"#)
        .unwrap();
    server
        .send_to(&dns_reply(&first, simple_dns::RCODE::NoError), client)
        .unwrap();
    // Answer every new lookup within the window.
    let mut asked = 1;
    let end = Instant::now() + Duration::from_millis(600);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        server
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .unwrap();
        let Ok((n, from)) = server.recv_from(&mut buf) else {
            break;
        };
        asked += 1;
        let _ = server.send_to(&dns_reply(&buf[..n], simple_dns::RCODE::NoError), from);
    }
    let mut reply = [0; 10];
    let connected = socks.read_exact(&mut reply).is_ok() && reply[1] == 0;
    let retry = platform.resilience.direct_retry;
    assert_eq!(
        (asked, connected),
        if retry { (2, true) } else { (1, false) },
        "{profile}: lookups and outcome of a direct dial across a network event"
    );
}

/// PL1-P5 (docs/specs/PL1-P5-resilience-defaults.md): each class C switch
/// is the instance's field alone. Every profile is run with the field the
/// other way round from its default; the shared code then behaves as the
/// field says, whatever the target.
#[test]
fn resilience_fields_alone_switch_the_behaviour() {
    let android = Platform::for_target(Target::Android).resilience;
    std::thread::scope(|s| {
        for profile in Profile::ALL {
            let base = Platform::for_target(profile.target());
            s.spawn(move || {
                let mut p = base;
                p.resilience.udp_resend = match base.resilience.udp_resend {
                    Some(_) => None,
                    None => android.udp_resend,
                };
                plain_dns_resend_with(&format!("{profile} udp_resend flipped"), p);
            });
            s.spawn(move || {
                let mut p = base;
                p.resilience.direct_retry = !base.resilience.direct_retry;
                direct_lookup_across_network_event(&format!("{profile} direct_retry flipped"), p);
            });
            // SERVFAIL asks again only with both switches on.
            for (servfail, retry) in [(true, true), (true, false), (false, true)] {
                s.spawn(move || {
                    let mut p = base;
                    p.resilience.servfail_transient = servfail;
                    p.resilience.direct_retry = retry;
                    direct_lookup_after_servfail_with(
                        &format!("{profile} servfail={servfail} retry={retry}"),
                        p,
                    );
                });
            }
        }
    });
}

// ---- PL2 M4: network events ----

#[derive(Deserialize)]
struct NetworkEvent {
    event: String,
    request: Value,
    udp: String,
    tcp: String,
}

fn network_events() -> Vec<NetworkEvent> {
    let mut table: Value = serde_json::from_str(include_str!("conformance/network.json")).unwrap();
    serde_json::from_value(table["events"].take()).unwrap()
}

/// Each host sends the levels of conformance/network.json: offline 1, the
/// same network 0, a moved path 2 (with its addresses), another network 3,
/// and a DNS-only change without a level.
#[test]
fn hosts_send_the_network_levels() {
    requires(
        MAC_NETWORK_SWIFT,
        &[
            "guard connectivity == .online else { return 1 }",
            "case .same: return 0",
            "case .minor: return wasOnline ? nil : 0",
            "case .interfaces: return 2",
            "case .major: return 3",
        ],
    );
    requires(
        MAC_CORE_SWIFT,
        &[
            "guard let change = event.coreChange(wasOnline: wasOnline) else {",
            "ar_core_clear_cache(s.core, false)",
            r#""change": change, "addresses": change == 2 ? MacInterfaceAddresses.current() : [],"#,
        ],
    );
    requires(
        IOS_TUNNEL_SWIFT,
        &[
            r#"request["change"] = 1"#,
            r#"request["change"] = change"#,
            "let change = corePath.change(to: key, wake: wake)",
            "self.refreshPath(session, revision: revision, key: key, change: nil, attempt: attempt + 1)",
        ],
    );
    requires(
        IOS_POLICY_SWIFT,
        &[
            "if changed(from: lastOnline, to: next) { return 3 }",
            "return reference == next ? 0 : 2",
            "IOSPathTransition.change(previous: delivered, lastOnline: lastOnline, next: next, wake: wake)",
        ],
    );
    requires(
        RUST_TUNNEL_KT,
        &[
            "!connected -> if (online || (core != 0L && coreOnline)) 1 else null",
            "TunnelNetwork.change(lastPath, path, switched, !online)",
            r#"if (change != null) event.put("online", connected).put("change", change)"#,
            r#"if (change == 2 && path != null) event.put("addresses", JSONArray(localAddresses(path)))"#,
        ],
    );
    requires(
        TUNNEL_NETWORK_KT,
        &[
            "if (last.identity != next.identity) return 3",
            "return if (last.addresses.toSet() == next.addresses.toSet()) 0 else 2",
        ],
    );
    requires(
        ROUTER_MONITOR,
        &[
            "Some(last) if last.interface != next.interface => Some(NetworkChange::Other),",
            "Some(last) if last.addresses != next.addresses => Some(NetworkChange::Path),",
            "return online.then_some(NetworkChange::Offline);",
            "watch_wan(rt, state);",
            "s.network(&req, &Handle::current())",
        ],
    );
}

/// What each event keeps, live under every profile: one SOCKS5 UDP
/// association (does it keep its outbound socket?) and one TCP connection
/// through the core.
#[test]
fn network_events_under_every_profile() {
    for profile in Profile::ALL {
        network_events_for(profile);
    }
}

fn network_events_for(profile: Profile) {
    use std::io::{Read, Write};
    let (core, port) = start_on_free_port(
        profile,
        0,
        |port| json!({"version":1,"mixedPort":port,"rules":"MATCH,DIRECT"}),
    );
    let socks = || {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut hello = [0; 2];
        s.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 0]);
        s
    };
    // The UDP association and the destination that sees its source.
    let dst = UdpSocket::bind("127.0.0.1:0").unwrap();
    dst.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut control = socks();
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .connect(("127.0.0.1", u16::from_be_bytes([reply[8], reply[9]])))
        .unwrap();
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend(dst.local_addr().unwrap().port().to_be_bytes());
    packet.extend(b"m4");
    let source = || {
        client.send(&packet).unwrap();
        let mut buf = [0; 64];
        let (n, from) = dst.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"m4");
        from
    };
    // The TCP connection: (through the core, the destination's end).
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = || {
        let mut s = socks();
        s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1]).unwrap();
        s.write_all(&target.local_addr().unwrap().port().to_be_bytes())
            .unwrap();
        let mut reply = [0; 10];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(reply[1], 0, "{profile}: SOCKS connect");
        let (peer, _) = target.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        (s, peer)
    };
    let mut before = source();
    let mut tcp = open();
    for e in network_events() {
        let mut req = e.request.clone();
        req["op"] = json!("network");
        let reply: Value = serde_json::from_str(
            &core
                .control(&req.to_string())
                .unwrap_or_else(|err| panic!("{profile}: {}: {err}", e.event)),
        )
        .unwrap();
        // Let a closed connection's relay see its cancellation.
        std::thread::sleep(Duration::from_millis(100));
        let after = source();
        assert_eq!(
            after != before,
            e.udp == "reset",
            "{profile}: {}: UDP",
            e.event
        );
        before = after;
        let _ = tcp.0.write_all(b"p");
        let mut byte = [0; 1];
        let alive = matches!(tcp.1.read(&mut byte), Ok(1));
        assert_eq!(!alive, e.tcp == "closed", "{profile}: {}: TCP", e.event);
        assert_eq!(
            reply["closed"].as_u64().unwrap() > 0,
            e.tcp == "closed",
            "{profile}: {}: {reply}",
            e.event
        );
        if !alive {
            tcp = open();
        }
    }
    drop(control);
}
