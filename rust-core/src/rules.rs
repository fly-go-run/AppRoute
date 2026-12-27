mod refresh;
use crate::policy::Flow;
include!(concat!(env!("OUT_DIR"), "/snapshots.rs"));
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::{collections::HashMap, net::IpAddr, sync::Arc};

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    pub behavior: String,
    #[serde(default)]
    payload: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
}

impl Definition {
    pub(crate) fn inline(behavior: &str, payload: Vec<String>) -> Self {
        Self {
            behavior: behavior.to_owned(),
            payload,
            interval: None,
            snapshot: None,
        }
    }
    pub fn report(&self, name: &str) -> serde_json::Value {
        let count =
            self.snapshot
                .as_deref()
                .and_then(snapshot)
                .map_or(self.payload.len(), |(_, body)| {
                    body.lines()
                        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
                        .count()
                });
        serde_json::json!({"name":name,"type":"Rule","behavior":self.behavior,"vehicleType":if self.snapshot.is_some(){"File"}else{"Inline"},"ruleCount":count,"updatedAt":"0001-01-01T00:00:00Z"})
    }
}
pub type Sets = HashMap<String, Arc<Set>>;

pub enum Set {
    Refreshable(Arc<Remote>),
    Bundled {
        exact: Vec<&'static str>,
        suffix: Vec<&'static str>,
    },
    Domains {
        index: DomainIndex,
        stars: Vec<String>,
    },
    Networks {
        v4: Vec<(u128, u128)>,
        v6: Vec<(u128, u128)>,
    },
    Classical(Vec<Condition>),
}
// A +. rule matches two scopes but needs only one string. The validated
// names are ASCII, at most 253 bytes long, and share one allocation.
#[derive(Default)]
pub struct DomainIndex {
    names: String,
    entries: Vec<DomainEntry>,
}

struct DomainEntry {
    offset: u32,
    len: u8,
    exact: bool,
    below: bool,
}

impl DomainEntry {
    fn name<'a>(&self, names: &'a str) -> &'a str {
        let start = self.offset as usize;
        &names[start..start + self.len as usize]
    }
}

impl DomainIndex {
    fn push(&mut self, line: &str) -> Option<()> {
        let name = line
            .strip_prefix("+.")
            .or_else(|| line.strip_prefix('.'))
            .unwrap_or(line);
        crate::wire::validate(name, 53).ok()?;
        let start = self.names.len();
        self.entries.push(DomainEntry {
            offset: start.try_into().ok()?,
            len: name.len().try_into().ok()?,
            exact: !line.starts_with('.'),
            below: name != line,
        });
        self.names.push_str(name);
        self.names[start..].make_ascii_lowercase();
        Some(())
    }

    fn finish(&mut self) {
        let names = &self.names;
        self.entries.sort_unstable_by_key(|entry| entry.name(names));
        self.entries.dedup_by(|next, kept| {
            if next.name(names) != kept.name(names) {
                return false;
            }
            kept.exact |= next.exact;
            kept.below |= next.below;
            true
        });
    }

    fn matches(&self, domain: &str) -> bool {
        let mut part = domain;
        loop {
            if let Ok(i) = self
                .entries
                .binary_search_by_key(&part, |entry| entry.name(&self.names))
            {
                let entry = &self.entries[i];
                let allowed = if part.len() == domain.len() {
                    entry.exact
                } else {
                    entry.below
                };
                if allowed {
                    return true;
                }
            }
            let Some((_, next)) = part.split_once('.') else {
                return false;
            };
            part = next;
        }
    }
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u32::from(v) as u128,
        IpAddr::V6(v) => v.into(),
    }
}
fn merge(ranges: &mut Vec<(u128, u128)>) {
    ranges.sort_unstable();
    let mut used = 0;
    for i in 0..ranges.len() {
        let (a, b) = ranges[i];
        if used > 0 && a <= ranges[used - 1].1.saturating_add(1) {
            ranges[used - 1].1 = ranges[used - 1].1.max(b)
        } else {
            ranges[used] = (a, b);
            used += 1
        }
    }
    ranges.truncate(used);
}
impl Set {
    pub fn compile(mut def: Definition) -> Option<Self> {
        if let Some(url) = def.snapshot.take() {
            if !def.payload.is_empty() {
                return None;
            }
            let (kind, data) = snapshot(&url)?;
            if kind != def.behavior {
                return None;
            }
            if kind == "domain" {
                let mut exact = Vec::new();
                let mut suffix = Vec::new();
                for line in data
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.starts_with('#'))
                {
                    if let Some(s) = line.strip_prefix("+.") {
                        suffix.push(s)
                    } else {
                        exact.push(line)
                    }
                }
                suffix.sort_unstable();
                exact.sort_unstable();
                return Some(Self::Bundled { exact, suffix });
            }
            def.payload = data.lines().map(str::to_owned).collect()
        }
        Self::compile_inline(&def)
    }

    pub(crate) fn compile_inline(def: &Definition) -> Option<Self> {
        let lines = def
            .payload
            .iter()
            .map(|v| v.trim())
            .filter(|v| !v.is_empty() && !v.starts_with('#'));
        match def.behavior.as_str() {
            "domain" => {
                let mut index = DomainIndex::default();
                let mut stars = Vec::new();
                for line in lines {
                    if line.contains('*') {
                        if line.starts_with(['.', '+'])
                            || line.split('.').any(|s| s.contains('*') && s != "*")
                            || stars.len() >= 4096
                            || crate::wire::validate(&line.replace('*', "a"), 53).is_err()
                        {
                            return None;
                        }
                        stars.push(line.to_ascii_lowercase());
                    } else {
                        index.push(line)?;
                    }
                }
                if index.entries.is_empty() && stars.is_empty() {
                    return None;
                }
                index.finish();
                Some(Self::Domains { index, stars })
            }
            "ipcidr" => {
                let (mut v4, mut v6) = (Vec::new(), Vec::new());
                for line in lines {
                    let net: IpNet = line.parse().ok()?;
                    let v = if net.addr().is_ipv4() {
                        &mut v4
                    } else {
                        &mut v6
                    };
                    v.push((number(net.network()), number(net.broadcast())))
                }
                if v4.is_empty() && v6.is_empty() {
                    return None;
                }
                merge(&mut v4);
                merge(&mut v6);
                Some(Self::Networks { v4, v6 })
            }
            "classical" => {
                let mut conditions = Vec::new();
                for line in lines {
                    conditions.push(Condition::parse(line, &Sets::new(), 0)?)
                }
                (!conditions.is_empty()).then_some(Self::Classical(conditions))
            }
            _ => None,
        }
    }
    pub fn contains_v4(&self, ip: std::net::Ipv4Addr) -> bool {
        match self {
            Self::Refreshable(r) => r.value.read().is_ok_and(|s| s.contains_v4(ip)),
            Self::Networks { v4, .. } => {
                let x = number(IpAddr::V4(ip));
                let i = v4.partition_point(|(a, _)| *a <= x);
                i > 0 && v4[i - 1].1 >= x
            }
            _ => false,
        }
    }
    pub(crate) fn matches(&self, flow: &Flow, domain: &str, lookup: &mut Lookup) -> bool {
        match self {
            Self::Refreshable(v) => v
                .value
                .read()
                .is_ok_and(|s| s.matches(flow, domain, lookup)),
            Self::Bundled { exact, suffix } => {
                if domain.is_empty() {
                    return false;
                }
                if exact.binary_search(&domain).is_ok() {
                    return true;
                }
                let mut part = domain;
                loop {
                    if suffix.binary_search(&part).is_ok() {
                        return true;
                    }
                    let Some((_, next)) = part.split_once('.') else {
                        return false;
                    };
                    part = next;
                }
            }
            Self::Domains { index, stars } => {
                if domain.is_empty() {
                    return false;
                }
                if index.matches(domain) {
                    return true;
                }
                stars.iter().any(|pattern| {
                    let mut labels = domain.split('.');
                    pattern
                        .split('.')
                        .all(|p| labels.next().is_some_and(|d| p == "*" || p == d))
                        && labels.next().is_none()
                })
            }
            Self::Networks { v4, v6 } => lookup.get().is_some_and(|addr| {
                let v = if addr.is_ipv4() { v4 } else { v6 };
                let x = number(addr);
                let i = v.partition_point(|(a, _)| *a <= x);
                i > 0 && v[i - 1].1 >= x
            }),
            Self::Classical(items) => Condition::combine(items, flow, domain, lookup, false),
        }
    }
}

// The first pass runs synchronously on the caller. Only when an address
// rule is reached does the I/O worker resolve and replay with one answer.
// no-resolve can see an address learned earlier, but never triggers a query.
// A strict flow (no_query) uses an address it already has, such as the one a
// sniffed flow was opened with, but never triggers a query either.
pub(crate) struct Lookup {
    pub ip: Option<IpAddr>,
    pub answer: Option<Option<IpAddr>>,
    pub pending: bool,
    pub swapped: bool,
    pub disabled: bool,
    pub no_query: bool,
}
impl Lookup {
    fn get(&mut self) -> Option<IpAddr> {
        if self.ip.is_none() && !self.disabled {
            match self.answer {
                None => self.pending |= !self.no_query,
                Some(ip) => self.ip = ip,
            }
        }
        self.ip
    }
}

/// Anchored lookaheads at the start of a pattern can be evaluated as
/// independent predicates, preserving bounded matching on the flow path.
pub(crate) struct Pattern {
    checks: Vec<(bool, Regex)>,
    body: Regex,
}

impl Pattern {
    pub(crate) fn compile(input: &str, insensitive: bool) -> Option<Self> {
        if input.len() > 4096 {
            return None;
        }
        let (insensitive, input) = input
            .strip_prefix("(?i)")
            .map_or((insensitive, input), |s| (true, s));
        let compile = |v: &str| {
            RegexBuilder::new(v)
                .case_insensitive(insensitive)
                .size_limit(256 * 1024)
                .dfa_size_limit(128 * 1024)
                .build()
                .ok()
        };
        if let Some(body) = compile(input) {
            return Some(Self {
                checks: Vec::new(),
                body,
            });
        }
        let mut tail = input.strip_prefix('^')?;
        let mut checks = Vec::new();
        while tail.starts_with("(?=") || tail.starts_with("(?!") {
            if checks.len() == 8 {
                return None;
            }
            let positive = tail.starts_with("(?=");
            let inner = &tail[3..];
            let mut level = 0;
            let mut escaped = false;
            let mut class = false;
            let end = inner.char_indices().find_map(|(i, ch)| {
                if escaped {
                    escaped = false;
                    return None;
                }
                match ch {
                    '\\' => escaped = true,
                    '[' => class = true,
                    ']' => class = false,
                    '(' if !class => level += 1,
                    ')' if !class && level == 0 => return Some(i),
                    ')' if !class => level -= 1,
                    _ => {}
                }
                None
            })?;
            checks.push((positive, compile(&format!("^(?:{})", &inner[..end]))?));
            tail = &inner[end + 1..];
        }
        // In ^(?=a)(a)|b the b branch bypasses the assertion entirely.
        // Only split a leading assertion off an unambiguous sequence.
        let mut depth = 0u32;
        let mut chars = tail.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    chars.next()?;
                }
                '(' => depth += 1,
                ')' => depth = depth.checked_sub(1)?,
                '|' if depth == 0 => return None,
                '[' if tail.contains('|') => return None,
                _ => {}
            }
        }
        if checks.is_empty() {
            return None;
        }
        let body = compile(&format!("^(?:{tail})"))?;
        Some(Self { checks, body })
    }

    pub(crate) fn is_match(&self, s: &str) -> bool {
        self.checks.iter().all(|(want, re)| re.is_match(s) == *want) && self.body.is_match(s)
    }
}

// Swift PathPattern and Go use simple scalar lowercase, then compare bytes.
// Run '?' and '*' in byte mode so one question mark consumes one UTF-8 byte.
fn lower_path(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    s.chars()
        .map(|c| {
            if c == 'İ' {
                return 'i';
            }
            let mut mapped = c.to_lowercase();
            let first = mapped.next().unwrap_or(c);
            if mapped.next().is_some() {
                c
            } else {
                first
            }
        })
        .collect()
}

fn path_pattern(v: &str) -> Option<regex::bytes::Regex> {
    if v.len() > 4096 {
        return None;
    }
    let pattern = regex::escape(&lower_path(v))
        .replace(r"\*", "(?-u:.*)")
        .replace(r"\?", "(?-u:.)");
    regex::bytes::RegexBuilder::new(&format!("^{pattern}$"))
        .dot_matches_new_line(true)
        .size_limit(256 * 1024)
        .dfa_size_limit(128 * 1024)
        .build()
        .ok()
}

pub enum Condition {
    NoResolve(Box<Self>),
    Domain(String),
    Suffix(String),
    Keyword(String),
    Net(IpNet, bool, bool),
    Ports(char, Vec<(u16, u16)>),
    Identity(char, Vec<String>),
    Process(String),
    Path(String),
    PathWildcard(Box<regex::bytes::Regex>),
    Pattern(char, Box<Pattern>),
    Network(bool),
    Set(Arc<Set>, bool),
    And(Vec<Self>),
    Or(Vec<Self>),
    Not(Box<Self>),
    All,
}

fn ports(v: &str) -> Option<Vec<(u16, u16)>> {
    if v == "*" {
        return Some(vec![(0, u16::MAX)]);
    }
    let mut out = Vec::new();
    for s in v.split(['/', ',']).map(str::trim).filter(|s| !s.is_empty()) {
        if out.len() == 32 {
            return None;
        }
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        let a = a.trim_matches(['[', ']', ' ']).parse::<u16>().ok()?;
        let b = b.trim_matches(['[', ']', ' ']).parse::<u16>().ok()?;
        out.push((a.min(b), a.max(b)));
    }
    (!out.is_empty()).then_some(out)
}

fn parts(s: &str) -> Option<Vec<&str>> {
    let mut rest = s.strip_prefix('(')?.strip_suffix(')')?.trim();
    let mut result = Vec::new();
    while !rest.is_empty() {
        if !rest.starts_with('(') {
            return None;
        }
        let mut depth = 0usize;
        let mut escaped = false;
        let mut end = None;
        for (i, ch) in rest.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '(' {
                depth += 1
            }
            if ch == ')' {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
        }
        let i = end?;
        result.push(rest[1..i].trim());
        rest = rest[i + 1..].trim();
        if rest.is_empty() {
            break;
        }
        rest = rest.strip_prefix(',')?.trim();
        if rest.is_empty() {
            return None;
        }
    }
    (!result.is_empty()).then_some(result)
}

impl Condition {
    pub fn line<'a>(s: &'a str, sets: &Sets) -> Option<(Self, &'a str)> {
        let (kind, rest) = s.split_once(',')?;
        let kind = kind.trim().to_ascii_uppercase();
        if kind == "MATCH" {
            return Some((Self::All, rest.trim()));
        }
        if matches!(
            kind.as_str(),
            "AND" | "OR" | "NOT" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX"
        ) {
            let (expr, target) = s.rsplit_once(',')?;
            return Some((Self::parse(expr, sets, 0)?, target.trim()));
        }
        let mut values = rest.split(',').map(str::trim);
        let payload = values.next()?;
        let target = values.next()?;
        let mut expr = format!("{kind},{payload}");
        for attr in values {
            expr.push(',');
            expr.push_str(attr)
        }
        Some((Self::parse(&expr, sets, 0)?, target))
    }

    fn parse(text: &str, sets: &Sets, depth: usize) -> Option<Self> {
        if depth > 12 {
            return None;
        }
        let (kind, value) = text.split_once(',')?;
        let kind = kind.trim().to_ascii_uppercase();
        let k = kind.as_str();
        let mut v = value.trim();
        if v.is_empty() {
            return None;
        }
        let mut literal = false;
        let mut src = false;
        if matches!(k, "RULE-SET" | "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX") {
            let mut fields = v.split(',').map(str::trim);
            v = fields.next()?;
            for attr in fields {
                match attr {
                    "no-resolve" => literal = true,
                    "src" => src = true,
                    _ => return None,
                }
            }
        }
        let condition = match k {
            "AND" | "OR" | "NOT" => {
                let mut items = parts(v)?
                    .into_iter()
                    .map(|p| Self::parse(p, sets, depth + 1))
                    .collect::<Option<Vec<_>>>()?;
                match k {
                    "AND" => Self::And(items),
                    "OR" => Self::Or(items),
                    "NOT" if items.len() == 1 => Self::Not(Box::new(items.pop()?)),
                    _ => return None,
                }
            }
            "RULE-SET" => Self::Set(sets.get(v)?.clone(), src),
            "DOMAIN" => Self::Domain(v.to_ascii_lowercase()),
            "DOMAIN-SUFFIX" => Self::Suffix(v.to_ascii_lowercase()),
            "DOMAIN-KEYWORD" => Self::Keyword(v.to_ascii_lowercase()),
            "PROCESS-NAME" => Self::Process(v.to_string()),
            "PROCESS-PATH" => Self::Path(lower_path(v)),
            "PROCESS-PATH-WILDCARD" => Self::PathWildcard(Box::new(path_pattern(v)?)),
            "NETWORK" if v.eq_ignore_ascii_case("tcp") => Self::Network(false),
            "NETWORK" if v.eq_ignore_ascii_case("udp") => Self::Network(true),
            "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" | "SRC-IP-CIDR" | "SRC-IP-SUFFIX" => Self::Net(
                v.parse().ok()?,
                src || k.starts_with("SRC"),
                k.ends_with("SUFFIX"),
            ),
            "DST-PORT" | "SRC-PORT" | "IN-PORT" => Self::Ports(k.chars().next()?, ports(v)?),
            "IN-TYPE" | "IN-NAME" | "IN-USER" => {
                let values = v
                    .split('/')
                    .map(|s| s.trim().to_owned())
                    .collect::<Vec<_>>();
                if values.iter().any(String::is_empty) {
                    return None;
                }
                Self::Identity(k.chars().nth(3)?, values)
            }
            "DOMAIN-REGEX"
            | "DOMAIN-WILDCARD"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX"
            | "PROCESS-NAME-WILDCARD" => {
                if v.len() > 4096 {
                    return None;
                }
                let pattern = if k.ends_with("WILDCARD") {
                    format!(
                        "^{}$",
                        regex::escape(v).replace(r"\*", ".*").replace(r"\?", ".")
                    )
                } else {
                    v.to_owned()
                };
                let re = Pattern::compile(&pattern, true)?;
                Self::Pattern(
                    if k.starts_with("DOMAIN") {
                        'D'
                    } else if k.contains("PATH") {
                        'P'
                    } else {
                        'N'
                    },
                    Box::new(re),
                )
            }
            _ => return None,
        };
        Some(if literal {
            Self::NoResolve(Box::new(condition))
        } else {
            condition
        })
    }

    // An undecided address test does not preclude a decisive sibling.
    // Each branch owns its pending bit, including nested NOT and rule sets.
    fn combine(items: &[Self], f: &Flow, domain: &str, lookup: &mut Lookup, all: bool) -> bool {
        let mut unknown = false;
        for item in items {
            let value = item.matches(f, domain, lookup);
            if std::mem::take(&mut lookup.pending) {
                unknown = true;
            } else if value != all {
                return value;
            }
        }
        lookup.pending = unknown;
        all
    }

    pub fn matches(&self, f: &Flow, domain: &str, lookup: &mut Lookup) -> bool {
        let source = if lookup.swapped {
            // The destination's address. A flow named by a DNS reverse record
            // brings it in `answer` (see Set below).
            f.host.parse().ok().or(lookup.answer.flatten())
        } else {
            f.source.map(|s| s.ip())
        };
        match self {
            Self::NoResolve(inner) => {
                let saved = lookup.disabled;
                lookup.disabled = true;
                let result = inner.matches(f, domain, lookup);
                lookup.disabled = saved;
                result
            }
            Self::Domain(v) => domain == v,
            Self::Suffix(v) => {
                domain == v || domain.strip_suffix(v).is_some_and(|s| s.ends_with('.'))
            }
            Self::Keyword(v) => domain.contains(v),
            Self::Net(net, src, suffix) => {
                (if *src { source } else { lookup.get() }).is_some_and(|addr| {
                    if !suffix {
                        return net.contains(&addr);
                    }
                    let mask = u128::MAX
                        .checked_shr(128 - u32::from(net.prefix_len()))
                        .unwrap_or(0);
                    addr.is_ipv4() == net.addr().is_ipv4()
                        && number(addr) & mask == number(net.addr()) & mask
                })
            }
            Self::Ports(field, entries) => {
                let port = match field {
                    'D' if lookup.swapped => f.source.map(|s| s.port()),
                    'S' if lookup.swapped => Some(f.port),
                    'D' => Some(f.port),
                    'S' => f.source.map(|s| s.port()),
                    _ => f.in_port,
                };
                port.is_some_and(|p| entries.iter().any(|(lo, hi)| (*lo..=*hi).contains(&p)))
            }
            Self::Identity(field, values) => values.iter().any(|v| match field {
                'U' => f.user == v,
                'T' => {
                    v.eq_ignore_ascii_case(f.kind)
                        || (v.eq_ignore_ascii_case("SOCKS") && f.kind == "SOCKS5")
                }
                // AppRoute's generated intranet rules use the non-strict inbound.
                _ => {
                    v == f.in_name
                        || (v == "approute" && f.transparent() && !f.strict)
                        || (v == "approute-strict" && f.router() && f.strict)
                }
            }),
            Self::Process(v) => v.eq_ignore_ascii_case(f.process),
            Self::Path(v) => *v == lower_path(f.path),
            Self::PathWildcard(re) => {
                !f.path.is_empty() && re.is_match(lower_path(f.path).as_bytes())
            }
            Self::Network(udp) => *udp == f.udp,
            Self::Pattern(field, re) => {
                let text = match field {
                    'D' => domain,
                    'P' => f.path,
                    _ => f.process,
                };
                !text.is_empty() && re.is_match(text)
            }
            Self::Set(set, false) => set.matches(f, domain, lookup),
            Self::Set(set, true) => set.matches(
                f,
                "",
                &mut Lookup {
                    ip: source,
                    swapped: true,
                    // Never queried (disabled): it only carries the known
                    // destination address across the swap.
                    answer: Some(lookup.ip),
                    pending: false,
                    disabled: true,
                    no_query: true,
                },
            ),
            Self::And(items) => Self::combine(items, f, domain, lookup, true),
            Self::Or(items) => Self::combine(items, f, domain, lookup, false),
            Self::Not(item) => !item.matches(f, domain, lookup),
            Self::All => true,
        }
    }
}

pub struct Remote {
    bundled: bool,
    file: std::sync::OnceLock<std::path::PathBuf>,
    interval: u64,
    next: std::sync::atomic::AtomicU64,
    url: String,
    behavior: String,
    format: String,
    value: std::sync::RwLock<Set>,
    busy: tokio::sync::Mutex<()>,
}
impl Remote {
    pub fn new(
        url: String,
        behavior: String,
        format: String,
        value: Set,
        interval: Option<u64>,
        bundled: bool,
    ) -> Self {
        Self {
            bundled,
            url,
            behavior,
            format,
            value: std::sync::RwLock::new(value),
            file: Default::default(),
            interval: interval
                .filter(|s| *s > 0)
                .unwrap_or(crate::defaults::RULE_INTERVAL)
                .clamp(60, 31536000),
            next: Default::default(),
            busy: Default::default(),
        }
    }
    pub async fn update(&self, policy: &crate::policy::Policy) -> Result<serde_json::Value, ()> {
        let _guard = self.busy.try_lock().map_err(|_| ())?;
        let body = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            Box::pin(crate::subscription::download_rule(&self.url, policy)),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        let (behavior, format) = (self.behavior.clone(), self.format.clone());
        let file = self.file.get().cloned();
        let (report, next) = tokio::task::spawn_blocking(move || {
            Self::prepare(body, &behavior, &format, file.as_deref())
        })
        .await
        .map_err(|_| ())?
        .ok_or(())?;
        *self.value.write().map_err(|_| ())? = next;
        Ok(report)
    }

    fn prepare(
        body: String,
        behavior: &str,
        format: &str,
        file: Option<&std::path::Path>,
    ) -> Option<(serde_json::Value, Set)> {
        let (report, def) = crate::management::rule_definition(&body, behavior, format)?;
        drop(body);
        let compiled = Set::compile_inline(&def)?;
        if let Some(path) = file {
            Self::save(path, &def).ok()?;
        }
        Some((report, compiled))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ap3_matches_scalar_lowercase_then_utf8_bytes() {
        let path = lower_path("/Apps/İΣ/中");
        assert!(path_pattern("/apps/iσ/???")
            .unwrap()
            .is_match(path.as_bytes()));
        assert!(!path_pattern("/apps/*/?").unwrap().is_match(path.as_bytes()));
        assert!(Pattern::compile("^(?!x)(a)|b", false).is_none());
        assert!(Pattern::compile("^(?!x)(a|b)", false)
            .unwrap()
            .is_match("b"));
    }
}
