use super::{
    config::{Config, Loaded},
    managed::Ledger,
    monitor::Monitor,
};
use crate::{
    desktop, engine::State, gateway::Response, policy::Policy, rest::refused, sources::Pass,
};
use futures_util::future::BoxFuture;
use serde_json::{json, Value};
use std::{
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::Instant,
};

/// The outbound mode in the state directory.
pub(super) const MODE_FILE: &str = "outbound-mode";

pub(crate) struct Gateway {
    pub(super) cfg: RwLock<Config>,
    path: PathBuf,
    pub base: String,
    pub monitor: Monitor,
    /// Held by whatever replaces the policy or its settings.
    pub(super) updates: tokio::sync::Mutex<()>,
    /// The changes an agent made (AG1).
    pub(super) ledger: Mutex<Ledger>,
    /// How many undos want `updates` now.
    pub(super) urgent: tokio::sync::watch::Sender<u32>,
    /// How many of an agent's tests and diagnoses run at once (AG1).
    pub(super) probes: tokio::sync::Semaphore,
    start: Instant,
    /// The UDP TPROXY counters, once its listeners started.
    pub(crate) tproxy: OnceLock<Arc<super::udp_pool::Stats>>,
}

/// The gateway attached to `state` (`State::gateway`).
pub(crate) fn of(state: &State) -> Option<&Gateway> {
    let any: &dyn std::any::Any = &**state.gateway.get()?;
    any.downcast_ref()
}

impl Gateway {
    pub(super) fn new(
        path: PathBuf,
        cfg: Config,
        ledger: Ledger,
        p: &Policy,
    ) -> Result<Self, String> {
        let home = cfg.home();
        // The Go daemon's choices, by label, into the Rust daemon's first
        // file; the selections component reads that once (PL2-M1).
        let file = home.join(crate::selections::LEGACY);
        if !file.exists() && !home.join(crate::selections::FILE).exists() {
            if let Ok(raw) = desktop::read(&cfg.home_dir.join("selections.v1.json"), 4 << 20) {
                if let Ok(mut v) = serde_json::from_slice::<Value>(&raw) {
                    if v["version"] == 1 {
                        if let Some(map) = v["selections"].as_object_mut() {
                            for (name, member) in map.iter_mut() {
                                let Some(g) = p.groups.get(name) else {
                                    continue;
                                };
                                let Some(label) = member.as_str() else {
                                    continue;
                                };
                                if g.check_selection(label).is_err() {
                                    let mut found = p.nodes.keys().filter(|n| {
                                        n.split_once(" · ").is_some_and(|(base, _)| base == label)
                                            && g.check_selection(n).is_ok()
                                    });
                                    if let Some(first) =
                                        found.next().filter(|_| found.next().is_none())
                                    {
                                        *member = json!(first);
                                    }
                                }
                            }
                            desktop::write(&file, v.to_string().as_bytes())
                                .map_err(|_| "selection import failed")?;
                        }
                    }
                }
            }
        }
        if let Some(pool) = &p.dns.pool {
            pool.attach(home.join("fakeip.v2"));
            if pool.failed() {
                return Err("cannot open fake IP journal".into());
            }
        }
        Ok(Self {
            path,
            base: cfg.controller.base_path.trim_end_matches('/').into(),
            monitor: Monitor::new(&cfg),
            cfg: RwLock::new(cfg),
            updates: Default::default(),
            ledger: Mutex::new(ledger),
            urgent: tokio::sync::watch::Sender::new(0),
            probes: tokio::sync::Semaphore::new(4),
            start: Instant::now(),
            tproxy: OnceLock::new(),
        })
    }

    pub async fn reload(
        &self,
        state: &Arc<State>,
        mode: Option<&str>,
        refresh: bool,
    ) -> Result<(), String> {
        let pass = if refresh { Pass::Timer } else { Pass::Load };
        self.reload_with(state, mode, pass).await
    }
    pub async fn reload_with(
        &self,
        state: &Arc<State>,
        mode: Option<&str>,
        pass: Pass<'_>,
    ) -> Result<(), String> {
        loop {
            // An undo that is due goes first; the reload then starts over.
            if let Some(result) = self.reload_once(state, mode, pass).await {
                return result;
            }
        }
    }
    async fn reload_once(
        &self,
        state: &Arc<State>,
        mode: Option<&str>,
        pass: Pass<'_>,
    ) -> Option<Result<(), String>> {
        let _lock = self.updates.lock().await;
        let mut urgent = self.urgent.subscribe();
        tokio::select! {
            result = self.reload_now(state, mode, pass) => Some(result),
            _ = urgent.wait_for(|n| *n > 0) => None,
        }
    }
    async fn reload_now(
        &self,
        state: &Arc<State>,
        mode: Option<&str>,
        pass: Pass<'_>,
    ) -> Result<(), String> {
        let shadow = {
            let current = self.cfg.read().unwrap();
            current.shadow.then(|| current.home_dir.clone())
        };
        let mut cfg = Config::read(&self.path, shadow.as_deref())?;
        // A start that went on without managed.json: a reload the owner asks
        // for needs the file, the rest go on as they are.
        let faulty = self.ledger.lock().unwrap().fault.is_some();
        let mut repaired = None;
        let mut edited = None;
        cfg.managed = self.cfg.read().unwrap().managed.clone();
        if faulty && mode.is_none() && matches!(pass, Pass::Load) {
            let (ledger, managed) = Ledger::open(&self.path, shadow.as_deref());
            if let Some(fault) = ledger.fault {
                return Err(fault.detail);
            }
            cfg.managed = managed;
            repaired = Some(ledger);
        } else if !faulty {
            // Edited by hand as well, or as the daemon last wrote it.
            edited = self.ledger.lock().unwrap().edited()?;
            if let Some((managed, _)) = &edited {
                cfg.managed = managed.clone();
            }
        }
        {
            let old = self.cfg.read().unwrap();
            if cfg.home_dir != old.home_dir {
                cfg.mode = old.mode.clone();
            }
            cfg.pin(&old);
            if let Some(mode) = mode {
                if !matches!(mode, "direct" | "rule" | "global") {
                    return Err("invalid outbound mode".into());
                }
                cfg.mode = mode.into();
            }
        }
        if let Some(ledger) = &mut repaired {
            ledger.resume(&self.ledger.lock().unwrap());
            ledger.recover(&mut cfg);
        }
        // Compiled after the policy in effect, so a renamed node keeps what
        // pointed at it (R1), as on every other target (PL2-M1).
        let previous = state.policy.read().map_err(|_| "lock unavailable")?.clone();
        let (loaded, cache) = cfg.stage(pass, false, Some(previous)).await?;
        loaded.policy.refresh_bypass().await;
        self.publish(state, loaded, mode.is_some())?;
        if let Some((_, seen)) = edited {
            self.ledger.lock().unwrap().adopt(seen);
        }
        if let Some(ledger) = repaired {
            *self.ledger.lock().unwrap() = ledger;
            self.settle_now(state);
        }
        // Publication succeeded. A cache write failure cannot roll the live policy back.
        if cache.commit().await.is_err() {
            eprintln!("rabbod: policy active, source cache write failed");
        }
        Ok(())
    }

    /// Puts a compiled configuration into effect, and its mode on disk.
    pub(super) fn publish(
        &self,
        state: &Arc<State>,
        loaded: Loaded,
        save_mode: bool,
    ) -> Result<(), String> {
        let path = loaded.cfg.home().join(MODE_FILE);
        let mut current = self.cfg.write().unwrap();
        let persist = |value: &str| {
            desktop::write(&path, format!("{value}\n").as_bytes()).map_err(|_| "cannot save mode")
        };
        if save_mode {
            persist(&loaded.cfg.mode)?;
        }
        if let Err(e) = state.publish(loaded.policy, &tokio::runtime::Handle::current()) {
            if save_mode {
                persist(&current.mode)?;
            }
            return Err(e);
        }
        *current = loaded.cfg;
        drop(current);
        self.monitor.sync.notify_one();
        Ok(())
    }

    pub fn config(&self) -> Value {
        self.cfg.read().unwrap().redacted()
    }

    pub fn devices(&self, p: &Policy) -> Value {
        let mut names = json!({});
        if let Ok(raw) = desktop::read(&self.cfg.read().unwrap().dhcp_leases, 4 << 20) {
            for line in String::from_utf8_lossy(&raw).lines() {
                let mut fields = line.split_whitespace().skip(2);
                if let (Some(ip), Some(host)) = (
                    fields.next().and_then(|s| s.parse::<Ipv4Addr>().ok()),
                    fields.next().filter(|s| *s != "*"),
                ) {
                    names[ip.to_string()] = json!(host);
                }
            }
        }
        if let Some(table) = super::Table::of(p) {
            for d in table.devices.iter().filter(|d| !d.managed) {
                if d.cidr.prefix_len() == d.cidr.max_prefix_len() && !d.name.is_empty() {
                    names[d.cidr.addr().to_string()] = json!(d.name)
                }
            }
        }
        names
    }
    pub fn metrics(&self, state: &State, p: &Policy, mut out: Value) -> Value {
        let (live, peak, blocks) = super::heap::snapshot();
        out["rustHeapLiveBytes"] = json!(live);
        out["rustHeapPeakBytes"] = json!(peak);
        out["rustHeapLiveBlocks"] = json!(blocks);
        let t = &out["traffic"];
        let get = |key: &str| t[key].as_u64().unwrap_or_default();
        let (up, down) = (
            get("tcpUploadBytes") + get("udpUploadBytes"),
            get("tcpDownloadBytes") + get("udpDownloadBytes"),
        );
        // Today's, by the system zone (PL2 D4, src/traffic.rs).
        let today = state.traffic.get().map_or_else(Default::default, |l| {
            l.today_with(|| crate::traffic::read(&state.meters))
        });
        out["traffic"]["proxy"] = json!(today.proxy);
        out["traffic"]["direct"] = json!(today.direct);
        out["uptimeSec"] = json!(self.start.elapsed().as_secs());
        out["activeConns"] = json!(state.book.count());
        out["uploadTotal"] = json!(up);
        out["downloadTotal"] = json!(down);
        let proc = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let memory = |key: &str| {
            proc.lines()
                .find_map(|s| {
                    s.strip_prefix(key)?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()
                })
                .unwrap_or_default()
                * 1024
        };
        out["memAlloc"] = json!(memory("VmRSS:"));
        out["rssAnonBytes"] = json!(memory("RssAnon:"));
        out["rssPeakBytes"] = json!(memory("VmHWM:"));
        out["memSys"] = json!(memory("VmSize:"));
        if let Some(lan) = &p.dns.lan {
            let c = &lan.counts;
            let n = |v: &std::sync::atomic::AtomicU64| v.load(std::sync::atomic::Ordering::Relaxed);
            out["dns"] = json!({"total":n(&c.total),"direct":n(&c.direct),
                "proxyDoH":n(&c.proxy),"cnFallback":n(&c.domestic),
                "fakeIP":n(&c.fake),"blockedHTTPS":n(&c.https),
                "filteredAAAA":n(&c.aaaa),"rejected":n(&c.rejected),
                "hosts":n(&c.hosts),"errors":n(&c.errors)});
        }
        out["conflicts"] = self.monitor.conflicts.read().unwrap().clone();
        out["bypassedNodeIPs"] =
            json!(super::Table::of(p).map_or(0, |t| t.ips.read().unwrap().len()));
        if let Some(stats) = self.tproxy.get() {
            out = stats.snapshot(out)
        } else {
            out["tproxyUDP"] = json!({});
            out["directUDPSockets"] = json!({});
        }
        out
    }
}

const UI: &str = include_str!("ui/index.html");

impl crate::gateway::Controller for Gateway {
    fn base(&self) -> &str {
        &self.base
    }

    fn page(&self) -> &'static str {
        UI
    }

    fn public(&self, method: &str, path: &str) -> bool {
        let url = path.split('?').next().unwrap_or("");
        method == "GET" && (matches!(url, "/" | "/ui") || url.starts_with("/ui/"))
    }

    fn route<'a>(
        &'a self,
        state: &'a Arc<State>,
        p: &'a Policy,
        method: &'a str,
        parts: &'a [&'a str],
        body: &'a [u8],
    ) -> Option<BoxFuture<'a, Response>> {
        Some(match (method, parts) {
            ("GET", ["router", kind]) => Box::pin(async move {
                Ok((
                    200,
                    match *kind {
                        "config" => self.config(),
                        "devices" => self.devices(p),
                        "availability" => self.monitor.availability(),
                        _ => return Err(404),
                    },
                ))
            }),
            ("PUT", ["router", "mode"]) => Box::pin(async move {
                let input = serde_json::from_slice::<Value>(body).map_err(|_| 400u16)?;
                let mode = input["mode"].as_str().ok_or(400u16)?;
                match self.reload(state, Some(mode), false).await {
                    Ok(()) => Ok((204, Value::Null)),
                    Err(e) => refused(e),
                }
            }),
            ("POST", ["reload"]) => Box::pin(async move {
                match self.reload(state, None, false).await {
                    Ok(()) => Ok((204, Value::Null)),
                    Err(e) => refused(e),
                }
            }),
            ("POST", ["ctl"]) => {
                Box::pin(async move { Ok((200, super::agent::answer(self, state, p, body).await)) })
            }
            ("GET", ["status" | "metrics"]) => Box::pin(async move {
                let result: Value = serde_json::from_str(&state.status().map_err(|_| 503u16)?)
                    .map_err(|_| 503u16)?;
                Ok((200, self.metrics(state, p, result)))
            }),
            _ => return None,
        })
    }
}
