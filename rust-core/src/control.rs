// In-process management only. No listener, credentials or upstream URLs.
// A lifetime guard follows the flow, even when the relay task is aborted.
use crate::{
    policy::{Exit, Flow, Node},
    Core,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
const HISTORY: usize = 256;
mod diagnostics;
mod network;
pub(crate) use network::NetworkChange;
#[derive(Default)]
struct Records {
    minute: Minute,
    active: BTreeMap<u64, Arc<Live>>,
    closed: VecDeque<Value>,
}
#[derive(Default)]
pub struct Book {
    pub hook: Mutex<Option<(u64, EventHook)>>,
    pub enabled: std::sync::atomic::AtomicBool,
    window: Mutex<diagnostics::Window>,
    sequence: AtomicU64,
    run_id: std::sync::OnceLock<u64>,
    serial: AtomicU64,
    records: Mutex<Records>,
}
pub struct Live {
    pub local: std::sync::OnceLock<std::net::IpAddr>,
    id: u64,
    start: Instant,
    info: Mutex<Value>,
    accounted_up: AtomicU64,
    accounted_down: AtomicU64,
    pub up: AtomicU64,
    pub down: AtomicU64,
    cancel: watch::Sender<bool>,
}
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
impl Live {
    pub async fn cancelled(&self) {
        let mut rx = self.cancel.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }
    fn snapshot(&self, end: bool) -> Value {
        let mut out = self.info.lock().unwrap().clone();
        out["end"] = json!(if end { now() } else { 0 });
        out["up"] = json!(self.up.load(Ordering::Relaxed));
        out["down"] = json!(self.down.load(Ordering::Relaxed));
        if *self.cancel.borrow() {
            out["failure"] = json!("cancelled");
        }
        if end && out["state"] == "dialing" && out["failure"] == "" {
            out["failure"] = json!("dial");
        }
        if end {
            out["state"] = json!("closed");
        }
        out
    }
}
pub struct Trace {
    pub mode: Option<&'static str>,
    native: Option<Arc<Native>>,
    pub live: Arc<Live>,
    book: Arc<Book>,
}
impl Trace {
    pub(crate) fn set_domain(&self, name: &str) {
        self.live.info.lock().unwrap()["host"] = json!(name);
    }

    pub fn decide(&self, exit: &Exit, entry: Option<&Node>, rule: &str) {
        let mut info = self.live.info.lock().unwrap();
        let (name, failure) = match exit {
            Exit::Proxy(n) if n.entry.get().is_some() && entry.is_none() => {
                (&*n.name, "missing-via")
            }
            Exit::Proxy(n) => (&*n.name, ""),
            #[cfg(unix)]
            Exit::Tailnet(_) => ("Tailscale", ""),
            Exit::Dns => ("DNS", ""),
            Exit::Direct => ("DIRECT", ""),
            Exit::Reject => ("REJECT", "rejected"),
            Exit::StrictDenied => ("REJECT", "strict-direct"),
            _ => ("", ""),
        };
        info["chain"] = if let Some(e) = entry {
            json!([e.name, name])
        } else {
            json!([name])
        };
        if let Some(group) = rule.rsplit(',').next().filter(|v| v.ends_with(" · 可回退")) {
            if let Some(chain) = info["chain"].as_array_mut() {
                chain.insert(0, json!(group));
            }
        }
        if let Some(mode) = self.mode.filter(|_| rule.trim().starts_with("MATCH,")) {
            info["mode"] = json!(mode);
        } else if let Some(fields) = info.as_object_mut() {
            fields.remove("mode");
        }
        // A gateway flow names its group's choice (`close_switches`).
        if matches!(
            info["inbound"].as_str(),
            Some("tproxy" | "redirect" | "router-socks")
        ) {
            info["routeTarget"] = json!(rule
                .split(',')
                .rev()
                .map(str::trim)
                .find(|s| !s.eq_ignore_ascii_case("no-resolve")));
        }
        info["failure"] = json!(failure);
        let mut parts = rule.split(',').map(str::trim);
        let key = parts.next().unwrap_or("");
        info["rule"] = json!(match key {
            "MATCH" => "Match",
            "RULE-SET" => "RuleSet",
            v => v,
        });
        info["payload"] = json!(if key == "MATCH" {
            ""
        } else {
            parts.next().unwrap_or("")
        });
    }
    pub(crate) fn dns(&self, path: &str, chain: &[&str]) {
        let mut info = self.live.info.lock().unwrap();
        info["dns"] = json!(path);
        info["chain"] = json!(chain);
    }
    pub fn ready(&self) {
        let mut info = self.live.info.lock().unwrap();
        info["state"] = json!("open");
        info["dialMs"] = json!(self.live.start.elapsed().as_millis() as u64);
        self.book.opened(&info);
        drop(info);
        if let Some(n) = &self.native {
            n.update(&self.live.snapshot(false), false);
        }
    }
    pub fn fail(&self, kind: &str) {
        self.live.info.lock().unwrap()["failure"] = json!(kind);
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        let snapshot = self.live.snapshot(true);
        if self.book.enabled.load(Ordering::Relaxed) {
            self.book.window.lock().unwrap().finish(&snapshot);
        }
        if let Some(n) = &self.native {
            n.update(&snapshot, true);
        }
        if let Ok(mut records) = self.book.records.lock() {
            records.rotate(now());
            records.minute.add(&self.live);
            records.active.remove(&self.live.id);
            if records.closed.len() >= HISTORY {
                records.closed.pop_back();
            }
            records.closed.push_front(snapshot);
        }
    }
}
impl Book {
    pub fn begin(self: &Arc<Self>, f: &Flow, host: &str) -> Trace {
        let id = self.serial.fetch_add(1, Ordering::Relaxed) + 1;
        let target = if f.host.contains(':') {
            format!("[{}]:{}", f.host, f.port)
        } else {
            format!("{}:{}", f.host, f.port)
        };
        let domain = if host.parse::<std::net::IpAddr>().is_ok() {
            ""
        } else {
            host
        };
        let info = json!({"id":id,"sourcePort":f.source.map_or(0,|a|a.port()),"destinationPort":f.port,
            "destinationIP":if f.host.parse::<std::net::IpAddr>().is_ok(){f.host}else{""},"target":target,"host":domain,"network":if f.udp{"udp"}else{"tcp"},"start":now(),"state":"dialing",
            "user":f.user.chars().take(128).collect::<String>(),"path":f.path.chars().take(512).collect::<String>(),"process":f.process.chars().take(128).collect::<String>(),"inbound":f.in_name,"failure":""});
        let info = if f.router() {
            let mut v = info;
            v["sourceIP"] = json!(f.source.map(|s| s.ip()));
            v
        } else {
            info
        };
        let live = Arc::new(Live {
            local: Default::default(),
            id,
            start: Instant::now(),
            info: Mutex::new(info),
            accounted_up: 0.into(),
            accounted_down: 0.into(),
            up: 0.into(),
            down: 0.into(),
            cancel: watch::channel(false).0,
        });
        {
            let mut r = self.records.lock().unwrap();
            r.rotate(now());
            r.active.insert(id, live.clone());
        }
        Trace {
            mode: None,
            native: None,
            live,
            book: self.clone(),
        }
    }
    pub(crate) fn list(&self, history: bool) -> Value {
        let (active, closed) = {
            let r = self.records.lock().unwrap();
            (
                r.active.values().rev().cloned().collect::<Vec<_>>(),
                if history {
                    r.closed.clone()
                } else {
                    VecDeque::new()
                },
            )
        };
        let mut items = active.iter().map(|x| x.snapshot(false)).collect::<Vec<_>>();
        items.extend(closed);
        items.sort_unstable_by_key(|v| std::cmp::Reverse(v["id"].as_u64()));
        Value::Array(items)
    }
    // R1: a member switch affects new connections. Only an actual node
    // removal tears down existing TCP paths (including a deleted entry).
    pub(crate) fn close_removed(&self, old: &crate::policy::Policy, next: &crate::policy::Policy) {
        let removed: std::collections::HashSet<&str> = old
            .nodes
            .keys()
            .chain(old.subscriptions.moves.keys())
            .filter(|name| !next.nodes.contains_key(next.subscriptions.moved(name)))
            .map(String::as_str)
            .collect();
        if removed.is_empty() {
            return;
        }
        for live in self.records.lock().unwrap().active.values() {
            let row = live.info.lock().unwrap();
            if row["network"] == "tcp"
                && row["chain"].as_array().is_some_and(|chain| {
                    chain
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|name| removed.contains(name))
                })
            {
                live.cancel.send_replace(true);
            }
        }
    }
    pub(crate) fn close_switches(
        &self,
        changed: &std::collections::HashMap<(String, bool), String>,
    ) {
        for live in self.records.lock().unwrap().active.values() {
            let row = live.info.lock().unwrap();
            let Some(group) = row["routeTarget"].as_str() else {
                continue;
            };
            if let Some(old) = changed.get(&(group.to_string(), row["network"] == "udp")) {
                if row["chain"]
                    .as_array()
                    .and_then(|a| a.last())
                    .and_then(Value::as_str)
                    == Some(old)
                {
                    live.cancel.send_replace(true);
                }
            }
        }
    }
    pub(crate) fn close(&self, id: Option<u64>) -> usize {
        let r = self.records.lock().unwrap();
        r.active
            .values()
            .filter(|c| id.is_none_or(|x| x == c.id) && !c.cancel.send_replace(true))
            .count()
    }
}
impl Core {
    pub fn control(&self, input: &str) -> Result<String, String> {
        if input.len() > 9 << 20 {
            return Err("request too large".into());
        }
        let req: Value = serde_json::from_str(input).map_err(|_| "invalid request")?;
        let field = |name: &str| req[name].as_str().ok_or("missing field");
        let book = &self.state.book;
        let result = match field("op")? {
            "status" => return self.status(),
            "persistError" => json!(self
                .state
                .resolver()
                .map_err(|_| "offline")?
                .pool
                .as_ref()
                .is_some_and(|p| p.failed())),
            "desktopSummary" => self.state.desktop_summary(),
            "readiness" => {
                let desktop = self.state.desktop.as_ref().ok_or("desktop unavailable")?;
                if req["enable"] == true {
                    desktop.readiness.enable(&self.state, self.worker());
                }
                json!(desktop.readiness.status())
            }
            "nodeRenames" => {
                let p = self.state.policy.read().map_err(|_| "lock unavailable")?;
                json!(p.subscriptions.moves)
            }
            "restoreSelections" => {
                let p = self
                    .state
                    .policy
                    .read()
                    .map_err(|_| "lock unavailable")?
                    .clone();
                let choices = req["selections"].as_object().ok_or("invalid selections")?;
                // The host's choices made while the core was off (macOS
                // pendingSelections, iOS's App Group table) or saved by its
                // older versions (PL2-M1), merged into the saved ones; a
                // renamed node is followed. A removed group or member cannot
                // invalidate the others: such a choice is kept for when it is
                // back while its group uses its default (PL2 D2), not the
                // choice it replaces; one for a group that became automatic
                // is dropped. A genuine persistence error is still reported
                // to the caller, and so is a core without a store: a host
                // removes what it handed over only once it is saved.
                if self.state.selections.get().is_none() {
                    return Err("selections unavailable".into());
                }
                for (group, target) in choices {
                    let name = target.as_str().ok_or("invalid selection")?;
                    let name = p.subscriptions.moved(name);
                    match p.groups.get(group) {
                        Some(g) if g.check_selection(name).is_ok() => self.select(group, name)?,
                        Some(g) if g.automatic() => {}
                        _ => self.state.keep_selection(group, name)?,
                    }
                }
                json!({"ok":true})
            }
            // The mobile notification needs two group choices and byte
            // totals, never the full policy, subscriptions or day history.
            "trafficSample" => {
                let meters = &self.state.meters;
                let mut up = 0;
                let mut down = 0;
                for t in [&meters.direct, &meters.proxy] {
                    up += t.tcp_up.load(Ordering::Relaxed) + t.udp_up.load(Ordering::Relaxed);
                    down += t.tcp_down.load(Ordering::Relaxed) + t.udp_down.load(Ordering::Relaxed);
                }
                let today = self
                    .state
                    .traffic
                    .get()
                    .map_or_else(Default::default, |ledger| {
                        ledger.today_with(|| {
                            let (direct, proxy) = meters.totals();
                            (now(), direct, proxy)
                        })
                    });
                let p = self.state.policy.read().map_err(|_| "lock unavailable")?;
                let choice = |key: &str| {
                    req[key]
                        .as_str()
                        .and_then(|name| p.groups.get(name))
                        .map(|g| g.selected_name())
                };
                json!({"up":up,"down":down,"today":today.proxy,"todayDirect":today.direct,
                    "selected":choice("group"),"auto":choice("auto")})
            }
            // PL2-M3: each subscription's state, for the host's UI.
            "sources" => self
                .state
                .sources
                .get()
                .ok_or("sources unavailable")?
                .manager()
                .status(Instant::now()),
            // Downloads now whatever their age and backoff; `ids` absent or
            // empty: every subscription. Blocks until the new policy applies.
            "refreshSources" => {
                let driver = self
                    .state
                    .sources
                    .get()
                    .ok_or("sources unavailable")?
                    .clone();
                let ids: Vec<String> = match req.get("ids") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(v) => {
                        serde_json::from_value(v.clone()).map_err(|_| "invalid source ids")?
                    }
                };
                // A host stopping the core does not wait for the downloads.
                self.inspect(driver.refresh(self.state.clone(), ids))
                    .ok_or("core stopping")??
            }
            // The host committed the document in effect: the cache of every
            // source it no longer names goes. Until then a rollback to the
            // previous document still finds its cache (src/sources/host.rs).
            "cleanSources" => {
                let driver = self.state.sources.get().ok_or("sources unavailable")?;
                driver.host().ok_or("sources unavailable")?.clean(self)?;
                json!({"ok":true})
            }
            // PL2-M2: today's traffic and the kept days (src/traffic.rs).
            "trafficDays" => self.state.traffic_days().ok_or("traffic unavailable")?,
            // A host's older counts, read once: {"days":[{"date","direct","proxy"}]}.
            "importTraffic" => {
                let ledger = self.state.traffic.get().ok_or("traffic unavailable")?;
                json!({"imported":ledger.import(&req["days"], now())?})
            }
            "splitZones" => {
                let zones: Vec<String> = serde_json::from_value(req["zones"].clone())
                    .map_err(|_| "invalid split DNS zones")?;
                let servers = req
                    .get("systemResolvers")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .map_err(|_| "invalid system resolvers")?;
                let occupied = match req.get("occupiedFakePools") {
                    None => 0,
                    Some(value) => value
                        .as_u64()
                        .filter(|n| *n <= 3 && servers.is_some())
                        .ok_or("invalid occupied fake pools")?
                        as u8,
                };
                let policy = self.state.policy.read().map_err(|_| "offline")?;
                policy.dns.update_zones(zones)?;
                if let Some(servers) = servers {
                    policy.dns.set_system_resolvers(servers, occupied);
                }
                json!({"ok":true})
            }
            // PL2 M4: the contract is documented in control/network.rs.
            "network" => self.state.network(&req, self.worker())?,
            #[cfg(feature = "modules")]
            "modulePanels" => {
                let p = self.state.policy.read().map_err(|_| "lock unavailable")?;
                if let Some(m) = &p.http_modules {
                    if let Some(id) = req["run"].as_u64() {
                        m.trigger(id as usize).map_err(|_| "unknown module job")?;
                    }
                    m.panels()
                } else {
                    json!([])
                }
            }
            "policyIssues" => {
                let p = self.state.policy.read().map_err(|_| "lock unavailable")?;
                json!({"missingTargets":p.missing_targets,
                       "groupIssues":p.empty_groups.iter().map(|name| json!({"group":name})).collect::<Vec<_>>()})
            }
            "diagnose" => self.diagnose(&req).ok_or("diagnosis failed")?,
            "connections" => book.list(false),
            "history" => book.list(true),
            "clearHistory" => {
                book.records.lock().unwrap().closed.clear();
                json!({"ok":true})
            }
            "close" => {
                json!({"closed":book.close(Some(req["id"].as_u64().ok_or("invalid connection id")?))})
            }
            "closeAll" => json!({"closed":book.close(None)}),
            "select" => {
                self.select(field("group")?, field("member")?)?;
                json!({"ok":true})
            }
            "clearCache" => {
                self.clear_cache(req["networkChanged"] == true);
                json!({"ok":true})
            }
            "apply" | "validate" => {
                let cfg = req.get("config").ok_or("missing configuration")?;
                let raw = cfg
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| cfg.to_string());
                if req["op"] == "apply" {
                    self.apply(&raw)?
                } else {
                    Self::validate(&raw)?
                }
                json!({"ok":true})
            }
            "probe" => {
                let node = self.probe(field("name")?).ok_or("unknown node")?;
                let ms = node
                    .run(
                        req["url"]
                            .as_str()
                            .unwrap_or("https://www.gstatic.com/generate_204"),
                    )
                    .map_err(|_| "probe failed")?;
                json!({"delayMs":ms})
            }
            "preview" => {
                let port = u16::try_from(req["port"].as_u64().ok_or("invalid port")?)
                    .map_err(|_| "invalid port")?;
                let network = field("network")?;
                if !matches!(network, "tcp" | "udp") {
                    return Err("invalid network".into());
                }
                let hint = req
                    .get("ip")
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty())
                    .map(|v| v.parse().map_err(|_| "invalid ip"))
                    .transpose()?;
                return self
                    .preview_with_ip(
                        Flow {
                            host: field("host")?,
                            port,
                            udp: network == "udp",
                            process: field("process").unwrap_or(""),
                            user: field("user").unwrap_or(""),
                            path: field("path").unwrap_or(""),
                            strict: req["strict"] == true,
                            source: None,
                            in_port: None,
                            kind: "TUNNEL",
                            in_name: "native",
                        },
                        req["resolve"] == true,
                        hint,
                    )
                    .ok_or("cannot preview".into());
            }
            "previewCandidate" => self.preview_candidate(&req)?,
            _ => return Err("unknown operation".into()),
        };
        Ok(result.to_string())
    }
}

// Account deltas at the minute boundary and on close, including flows which
// cross the boundary. Store only one completed minute and one bounded bucket.
#[derive(Default)]
struct Minute {
    start: u64,
    rows: std::collections::HashMap<MinuteKey, (u64, u64)>,
    sealed: Option<Value>,
}
impl Minute {
    fn add(&mut self, live: &Live) {
        let curr = (
            live.up.load(Ordering::Relaxed),
            live.down.load(Ordering::Relaxed),
        );
        let last = (
            live.accounted_up.swap(curr.0, Ordering::Relaxed),
            live.accounted_down.swap(curr.1, Ordering::Relaxed),
        );
        if curr == last {
            return;
        }
        let info = live.info.lock().unwrap();
        let key = |name: &str| info[name].as_str().unwrap_or("").to_string();
        let chain = info["chain"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        let mut id = (key("user"), key("process"), key("path"), chain);
        if self.rows.len() >= 1024 && !self.rows.contains_key(&id) {
            id = Default::default();
        }
        let entry = self.rows.entry(id).or_default();
        entry.0 += curr.0.saturating_sub(last.0);
        entry.1 += curr.1.saturating_sub(last.1);
    }
}
impl Records {
    fn rotate(&mut self, current: u64) {
        if self.minute.start == 0 {
            self.minute.start = current;
            return;
        }
        let to = current / 60000 * 60000;
        if to <= self.minute.start {
            return;
        }
        for v in self.active.values() {
            self.minute.add(v);
        }
        let rows=self.minute.rows.drain().map(|((user,process,path,chain),(up,down))|json!({"inUser":user,"process":process,"processPath":path,"chain":chain,"upload":up,"download":down})).collect::<Vec<_>>();
        self.minute.sealed = Some(
            json!({"from":self.minute.start,"to":to,"partial":to-self.minute.start!=60000 || current-to>1500,"rows":rows}),
        );
        self.minute.start = to;
    }
}
impl Book {
    pub fn count(&self) -> usize {
        self.records.lock().unwrap().active.len()
    }
    pub fn minute(&self) -> Option<Value> {
        let mut r = self.records.lock().unwrap();
        r.rotate(now());
        r.minute.sealed.clone()
    }
    pub async fn tick(self: Arc<Self>) {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(60000 - now() % 60000)).await;
            self.records.lock().unwrap().rotate(now());
            self.flush_window();
        }
    }
}

pub type EventHook = extern "C" fn(u64, *const std::ffi::c_char);
pub struct Native {
    callback: EventHook,
    generation: u64,
    token: u64,
    port: u16,
    totals: Mutex<(u64, u64, Value)>,
    dns_answered: AtomicU64,
    dns_failed: AtomicU64,
}
impl Native {
    pub(crate) fn missing_fake(&self) {
        self.totals.lock().unwrap().2 = json!({"failure":"dns","reason":"fake-ip-missing"});
    }
    fn emit(&self, mut event: Value) {
        event["token"] = json!(self.token);
        event["port"] = json!(self.port);
        event["at"] = json!(now());
        if let Ok(json) = std::ffi::CString::new(event.to_string()) {
            (self.callback)(self.generation, json.as_ptr());
        }
    }
    fn update(&self, row: &Value, finished: bool) {
        let chain = row["chain"].as_array().cloned().unwrap_or_default();
        let mut event = json!({"rule":row["rule"],"rulePayload":row["payload"],"chain":chain,"host":row["host"],"elapsedMs":row["dialMs"]});
        let offset = usize::from(
            chain
                .first()
                .and_then(Value::as_str)
                .is_some_and(|v| v.ends_with(" · 可回退")),
        );
        if chain.len() == offset + 2 {
            event["entry"] = json!([chain[offset]]);
            let mut path = chain;
            path.remove(offset);
            event["chain"] = json!(path);
        }
        for key in ["mode", "dns", "reason", "dnsAnswered", "dnsFailed"] {
            if let Some(value) = row.get(key) {
                event[key] = value.clone();
            }
        }
        if finished {
            // History also records interruptions after a successful dial.
            // Swift's failure field describes a connection that never opened.
            match row["failure"].as_str().unwrap_or("") {
                "" | "cancelled" | "io" | "dial" => {}
                "missing-via" => {
                    event["failure"] = json!("refused");
                    event["reason"] = json!("missing-via");
                }
                kind => event["failure"] = json!(kind),
            }
        }
        if finished {
            let mut totals = self.totals.lock().unwrap();
            if row["dns"].is_string() {
                if row["failure"] == "" {
                    self.dns_answered.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.dns_failed.fetch_add(1, Ordering::Relaxed);
                }
            }
            totals.0 += row["up"].as_u64().unwrap_or(0);
            totals.1 += row["down"].as_u64().unwrap_or(0);
            totals.2 = event;
        } else {
            self.emit(event)
        }
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        let (up, down, mut event) = std::mem::take(self.totals.get_mut().unwrap());
        event["closed"] = json!(true);
        if *self.dns_answered.get_mut() + *self.dns_failed.get_mut() > 0 {
            event["dnsAnswered"] = json!(*self.dns_answered.get_mut());
            event["dnsFailed"] = json!(*self.dns_failed.get_mut());
        }
        event["upload"] = json!(up);
        event["download"] = json!(down);
        self.emit(event)
    }
}
impl Book {
    pub fn native(&self, token: u64, port: u16) -> Option<Arc<Native>> {
        if token == 0 {
            return None;
        }
        let (generation, callback) = (*self.hook.lock().ok()?)?;
        Some(Arc::new(Native {
            callback,
            generation,
            token,
            port,
            totals: Mutex::default(),
            dns_answered: Default::default(),
            dns_failed: Default::default(),
        }))
    }
}
impl Trace {
    pub fn native(&mut self, flow: Option<Arc<Native>>) {
        if let Some(ref native) = flow {
            self.live.info.lock().unwrap()["sourcePort"] = json!(native.port);
        }
        self.native = flow;
    }
}
type MinuteKey = (String, String, String, Vec<String>);
