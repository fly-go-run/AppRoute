use crate::{
    engine::State,
    policy::{Exit, Node},
    wire,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    io::{self, ErrorKind},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, Weak,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Notify, Semaphore},
    task::JoinSet,
    time::timeout,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Definition {
    pub name: String,
    #[serde(rename = "type")]
    kind: String,
    pub members: Vec<String>,
    #[serde(default)]
    initial: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
    #[serde(default)]
    tolerance: Option<u64>,
}
impl Definition {
    pub fn exclude_landings(&mut self, chains: &HashMap<String, String>) -> bool {
        if matches!(self.kind.as_str(), "url-test" | "fallback") && !self.members.is_empty() {
            self.members.retain(|n| !chains.contains_key(n));
            if self
                .initial
                .as_ref()
                .is_some_and(|n| chains.contains_key(n))
            {
                self.initial = None;
            }
            self.members.is_empty()
        } else {
            false
        }
    }
}
#[derive(PartialEq, Eq, Hash)]
pub(crate) struct Target {
    tls: bool,
    authority: String,
    host: String,
    port: u16,
    path: String,
}
impl Target {
    pub(crate) fn parse(url: &str) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let tls = match scheme {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        if !url.bytes().all(|b| b.is_ascii_graphic()) || url.len() > 2048 || url.contains('#') {
            return None;
        }
        let (host, port) = if let Ok(addr) = authority.parse::<std::net::SocketAddr>() {
            (addr.ip().to_string(), addr.port())
        } else if let Some((host, p)) = authority.rsplit_once(':') {
            (host.to_owned(), p.parse().ok()?)
        } else {
            (authority.to_owned(), if tls { 443 } else { 80 })
        };
        wire::validate(&host, port).ok()?;
        Some(Self {
            tls,
            authority: authority.to_owned(),
            host,
            port,
            path: format!("/{path}"),
        })
    }
    pub(crate) async fn check(
        &self,
        node: &Arc<Node>,
        dns: Option<&crate::dns::Resolver>,
    ) -> io::Result<u64> {
        let start = Instant::now();
        let (mut io, _relay) = self.get(node, dns).await?;
        let mut data = Vec::new();
        let mut b = [0; 1024];
        while data.len() < 8192 {
            let n = io.read(&mut b).await?;
            if n == 0 {
                break;
            }
            data.extend_from_slice(&b[..n]);
            let mut headers = [httparse::EMPTY_HEADER; 64];
            let mut response = httparse::Response::new(&mut headers);
            if response
                .parse(&data)
                .map_err(|_| ErrorKind::InvalidData)?
                .is_complete()
            {
                let expected = if self.host == "www.gstatic.com" && self.path == "/generate_204" {
                    response.code == Some(204)
                } else {
                    matches!(response.code, Some(200..=299))
                };
                if expected {
                    return Ok(start.elapsed().as_millis().max(1) as u64);
                }
                break;
            }
        }
        Err(ErrorKind::InvalidData.into())
    }
}

impl Target {
    async fn get(
        &self,
        node: &Arc<Node>,
        dns: Option<&crate::dns::Resolver>,
    ) -> io::Result<(crate::secure::Stream, crate::relay::RelayTask)> {
        let prep = match dns {
            Some(d) => d.sockets(),
            None => crate::platform::SocketPrep::unbound(),
        };
        let link = Box::pin(wire::bootstrap(node, &self.host, self.port, dns, prep)).await?;
        let (app, _relay) = crate::relay::local_stream(link);
        let mut io: crate::secure::Stream = if self.tls {
            let (connector, name) =
                crate::secure::tls_client(&self.host, "").map_err(|_| ErrorKind::InvalidInput)?;
            // Process the target TLS records individually. The final HTTP
            // response and the proxy closing its outer session can arrive
            // in the same socket read after a Vision handoff.
            Box::new(
                connector
                    .connect(name, crate::vision::Records::new(app))
                    .await?,
            )
        } else {
            Box::new(app)
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.path, self.authority
        );
        io.write_all(request.as_bytes()).await?;
        io.flush().await?;
        Ok((io, _relay))
    }
    pub async fn download(
        &self,
        node: &Arc<Node>,
        dns: Option<&crate::dns::Resolver>,
        limit: usize,
        duration: Duration,
    ) -> io::Result<(usize, u64)> {
        let (mut io, _relay) = self.get(node, dns).await?;
        let mut data = Vec::new();
        let mut buf = vec![0; 16384];
        let mut size = loop {
            let n = io.read(&mut buf).await?;
            if n == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            data.extend(&buf[..n]);
            let mut fields = [httparse::EMPTY_HEADER; 48];
            let mut reply = httparse::Response::new(&mut fields);
            if let httparse::Status::Complete(pos) =
                reply.parse(&data).map_err(|_| ErrorKind::InvalidData)?
            {
                if !matches!(reply.code, Some(200..=299)) {
                    return Err(ErrorKind::InvalidData.into());
                }
                break (data.len() - pos).min(limit);
            }
            if data.len() > 16384 {
                return Err(ErrorKind::InvalidData.into());
            }
        };
        let start = Instant::now();
        let read = async {
            while size < limit {
                let max = buf.len().min(limit - size);
                let n = io.read(&mut buf[..max]).await?;
                if n == 0 {
                    break;
                }
                size += n;
            }
            Ok::<_, io::Error>(())
        };
        if let Ok(result) = timeout(duration, read).await {
            result?
        }
        Ok((size, start.elapsed().as_millis().max(1) as u64))
    }
}
pub struct Group {
    pub name: String,
    kind: String,
    entries: Vec<(String, Exit)>,
    selected: AtomicUsize,
    initial: usize,
    target: Option<Arc<Target>>,
    interval: Duration,
    tolerance: u64,
    measured: std::sync::atomic::AtomicI64,
    samples: Mutex<Vec<Option<u64>>>,
    last_use: AtomicU64,
    last_recheck: AtomicU64,
    recheck: Notify,
}

// Groups commonly probe the same nodes at startup. A shared result is valid
// only within this policy generation and for the exact same probe URL.
type ProbeSlot = Arc<tokio::sync::Mutex<Option<(Instant, Option<u64>)>>>;

impl Group {
    pub fn compile(
        def: Definition,
        exits: &HashMap<String, Exit>,
        budget: &crate::platform::Budget,
    ) -> Result<Self, String> {
        if def.members.is_empty()
            || def.members.len() > 2048
            || def.members.iter().collect::<HashSet<_>>().len() != def.members.len()
        {
            return Err("invalid members".into());
        }
        let target = match def.kind.as_str() {
            "select" if def.url.is_none() && def.interval.is_none() && def.tolerance.is_none() => {
                None
            }
            "url-test" | "fallback" => Some(Arc::new(
                Target::parse(def.url.as_deref().ok_or("health URL required")?)
                    .ok_or("invalid health URL")?,
            )),
            _ => return Err("invalid group type or parameters".into()),
        };
        let interval = def.interval.unwrap_or(match def.kind.as_str() {
            "url-test" => budget.url_test_interval_secs,
            "fallback" => budget.fallback_interval_secs,
            // A select group never probes.
            _ => 300,
        });
        if !(5..=86400).contains(&interval) {
            return Err("invalid probe interval".into());
        }
        let index = match def.initial {
            Some(v) => def
                .members
                .iter()
                .position(|m| m == &v)
                .ok_or("unknown initial selection")?,
            None if target.is_some() => 0,
            _ => return Err("missing initial selection".into()),
        };
        let mut entries = Vec::new();
        for member in def.members {
            let exit = exits.get(&member).ok_or("unknown member")?.clone();
            entries.push((member, exit));
        }
        Ok(Self {
            name: def.name,
            kind: def.kind,
            measured: 0.into(),
            samples: Mutex::new(vec![None; entries.len()]),
            entries,
            selected: AtomicUsize::new(index),
            initial: index,
            target,
            interval: Duration::from_secs(interval),
            tolerance: def.tolerance.unwrap_or(100),
            last_use: 0.into(),
            last_recheck: 0.into(),
            recheck: Notify::new(),
        })
    }

    pub fn healthy_member(&self, usable: impl Fn(&Node) -> bool) -> Option<&Exit> {
        std::iter::once(self.exit())
            .chain(self.entries.iter().map(|(_, v)| v))
            .map(Exit::selected)
            .find(|e| matches!(e,Exit::Proxy(n) if usable(n)))
    }
    pub fn automatic(&self) -> bool {
        self.target.is_some()
    }
    pub fn touch(&self) {
        let now = crate::control::now();
        let previous = self.last_use.swap(now, Ordering::Relaxed);
        let interval = self.interval.as_millis() as u64;
        // Wake a sleeping lazy group on its first use after missing a round.
        // A new group already probes on startup, and a recent sample is valid.
        if self.automatic() && now.saturating_sub(previous) > interval {
            let measured = self.measured_at() as u64;
            if measured != 0 && now.saturating_sub(measured) >= interval {
                self.recheck.notify_one();
            }
        }
    }

    // Coalesce failed application dials into at most one new check per 5 s.
    pub fn dial_failed(&self) {
        let now = crate::control::now();
        if self
            .last_recheck
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                (now.saturating_sub(last) >= 5000).then_some(now)
            })
            .is_ok()
        {
            self.recheck.notify_one();
        }
    }

    pub fn allowance(&self, name: &str) -> Duration {
        let current = self.selected.load(Ordering::Acquire);
        let delay = if self.entries[current].0 == name {
            self.samples.lock().unwrap()[current]
        } else {
            None
        };
        Self::wait(delay)
    }
    fn wait(delay: Option<u64>) -> Duration {
        Duration::from_millis(delay.map_or(2000, |ms| (ms.saturating_mul(3) / 2).clamp(800, 2000)))
    }

    // Called only once a connect is late or failed. Never add a DIRECT
    // candidate or reinterpret an explicit REJECT as a failed proxy.
    pub fn alternatives(&self, primary: &Node) -> Vec<(Arc<Node>, Duration)> {
        let current = self.selected.load(Ordering::Acquire);
        let times = self.samples.lock().unwrap();
        let mut nodes = Vec::new();
        for (i, (_, exit)) in self.entries.iter().enumerate() {
            let node = match exit.selected() {
                Exit::Reject => return Vec::new(),
                Exit::Proxy(node) => node,
                _ => continue,
            };
            if node.name == primary.name
                || node.entry.get().is_some()
                || self.kind == "fallback" && i <= current
                || self.measured_at() != 0 && times[i].is_none()
            {
                continue;
            }
            nodes.push((times[i].unwrap_or(u64::MAX), node));
        }
        if self.kind == "url-test" {
            nodes.sort_by_key(|(delay, _)| *delay);
        }
        let mut seen = HashSet::new();
        nodes
            .into_iter()
            .filter(|(_, n)| seen.insert(&n.name))
            .take(9)
            .map(|(delay, node)| (node.clone(), Self::wait(Some(delay))))
            .collect()
    }

    pub fn inherit(&self, previous: &Self, sources: &crate::import::renames::Sources) {
        if self.kind != previous.kind || self.target != previous.target {
            return;
        }
        let old = previous.selected.load(Ordering::Acquire);
        if self.automatic()
            || self.entries[self.initial].0 == sources.moved(&previous.entries[previous.initial].0)
        {
            if let Some(index) = self
                .entries
                .iter()
                .position(|(name, _)| name == sources.moved(&previous.entries[old].0))
            {
                self.selected.store(index, Ordering::Release);
            }
        }
        if !self.automatic() || previous.measured_at() == 0 {
            return;
        }
        let before: HashMap<_, _> = previous
            .entries
            .iter()
            .enumerate()
            .map(|(i, (name, exit))| (name, (i, exit)))
            .collect();
        let old_times = previous.samples.lock().unwrap();
        let mut times = Vec::with_capacity(self.entries.len());
        for (name, exit) in &self.entries {
            let Some(&(old_index, old_exit)) = before.get(name) else {
                return;
            };
            match (exit, old_exit) {
                (Exit::Proxy(a), Exit::Proxy(b)) if a.config_id == b.config_id => {}
                (Exit::Direct, Exit::Direct) | (Exit::Reject, Exit::Reject) => {}
                _ => return,
            }
            times.push(old_times[old_index]);
        }
        *self.samples.lock().unwrap() = times;
        self.measured
            .store(previous.measured_at(), Ordering::Relaxed);
        self.last_use
            .store(previous.last_use.load(Ordering::Relaxed), Ordering::Relaxed);
    }
    // A landing referenced indirectly through a nested selector could point
    // back at its own entry group. Only flat automatic groups can be entries.
    pub fn can_be_entry(&self) -> bool {
        self.automatic()
            && self
                .entries
                .iter()
                .all(|(_, exit)| matches!(exit, Exit::Proxy(_)))
    }

    pub(crate) fn udp_member(&self) -> &Exit {
        let current = self.selected.load(Ordering::Acquire);
        let own = &self.entries[current].1;
        if !self.automatic() || !matches!(own.selected(), Exit::Proxy(n) if !n.supports_udp()) {
            return own;
        }
        let times = self.samples.lock().unwrap();
        self.entries
            .iter()
            .enumerate()
            .filter(|(i, (_, exit))| {
                (self.kind != "fallback" || *i > current)
                    && matches!(exit.selected(), Exit::Proxy(n) if n.supports_udp())
                    && (self.measured_at() == 0 || times[*i].is_some())
            })
            .min_by_key(|(i, _)| {
                if self.kind == "fallback" {
                    *i as u64
                } else {
                    times[*i].unwrap_or(u64::MAX)
                }
            })
            .map_or(own, |(_, (_, exit))| exit)
    }
    pub(crate) fn selected_name(&self) -> &str {
        &self.entries[self.selected.load(Ordering::Acquire)].0
    }
    pub fn exit(&self) -> &Exit {
        &self.entries[self.selected.load(Ordering::Acquire)].1
    }
    pub fn check_selection(&self, member: &str) -> Result<usize, String> {
        if self.target.is_some() {
            return Err("automatic selection".into());
        }
        let i = self
            .entries
            .iter()
            .position(|(name, _)| name == member)
            .ok_or("unknown member")?;
        Ok(i)
    }
    pub fn select(&self, member: &str) -> Result<bool, String> {
        let i = self.check_selection(member)?;
        Ok(self.selected.swap(i, Ordering::AcqRel) != i)
    }
    /// Back to the configuration's initial member (PL2 D2: a manual
    /// group's newest choice is missing). True if that changed the member.
    pub fn select_initial(&self) -> bool {
        self.selected.swap(self.initial, Ordering::AcqRel) != self.initial
    }
    pub fn status(&self) -> Value {
        let samples = self.samples.lock().ok();
        let entries: Vec<_> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, (name, _))| json!({"name":name,"delayMs":samples.as_ref().and_then(|v|v[i])}))
            .collect();
        json!({"name":self.name,"type":self.kind,"selected":self.selected_name(),"members":entries})
    }

    pub fn measured_at(&self) -> i64 {
        self.measured.load(Ordering::Relaxed)
    }
    fn update(&self, times: Vec<Option<u64>>) -> bool {
        let previous_udp = self.udp_member().selected();
        self.measured
            .store(crate::control::now() as i64, Ordering::Relaxed);
        let current = self.selected.load(Ordering::Acquire);
        let healthy = times
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.map(|v| (i, v)));
        let next = if self.kind == "fallback" {
            healthy.into_iter().next()
        } else {
            healthy.min_by_key(|(_, v)| *v).filter(|(_, best)| {
                times[current].is_none_or(|old| old > best.saturating_add(self.tolerance))
            })
        };
        if let Ok(mut samples) = self.samples.lock() {
            *samples = times;
        }
        next.is_some_and(|(i, _)| self.selected.swap(i, Ordering::AcqRel) != i)
            || !std::ptr::eq(previous_udp, self.udp_member().selected())
    }

    // Only reuse a known-good selected member on the same path. Preserve
    // the original deadline: frequent wakes must not postpone normal checks.
    fn reusable_age(&self, now: u64, window: Duration, same_path: bool) -> Option<Duration> {
        let measured = self.measured_at() as u64;
        let age = Duration::from_millis(now.checked_sub(measured)?);
        if !same_path || measured == 0 || age >= window.min(self.interval) {
            return None;
        }
        let selected = self.selected.load(Ordering::Acquire);
        self.samples.lock().ok()?[selected].map(|_| age)
    }

    async fn run(
        self: Arc<Self>,
        state: Weak<State>,
        slots: Arc<Semaphore>,
        measurements: Vec<ProbeSlot>,
        mut network: tokio::sync::watch::Receiver<bool>,
        desktop: bool,
    ) {
        let Some(target) = self.target.clone() else {
            return;
        };
        let desktop_auto = desktop && self.name == crate::defaults::AUTO;
        let interval = self.interval;
        let mut elapsed =
            Duration::from_millis(crate::control::now().saturating_sub(self.measured_at() as u64));
        let mut run = self.measured_at() == 0;
        let mut fresh = false;
        // A policy reload may inherit old measurements without their path.
        // In that case require one completed round before reusing on wake.
        let mut checked_path = None;
        let mut check_wake = false;
        loop {
            if network.wait_for(|online| *online).await.is_err() {
                return;
            }
            if check_wake {
                check_wake = false;
                let Some(s) = state.upgrade() else { return };
                if let Some(age) = self.reusable_age(
                    crate::control::now(),
                    s.platform.wake_probe_reuse(),
                    checked_path == Some(s.probe_path.load(Ordering::Acquire)),
                ) {
                    elapsed = age;
                    run = false;
                    fresh = false;
                }
            }
            // During a Mac path recovery, give direct connectivity a chance
            // to settle before a full round can mark every member down.
            if desktop
                && state.upgrade().is_some_and(|s| {
                    s.desktop
                        .as_ref()
                        .is_some_and(|d| d.readiness.status() == "checking")
                })
            {
                if network.changed().await.is_err() {
                    return;
                }
                run = true;
                fresh = true;
                continue;
            }
            if !run {
                let recently_used = || {
                    crate::control::now().saturating_sub(self.last_use.load(Ordering::Relaxed))
                        <= interval.as_millis() as u64
                };
                run = tokio::select! {
                    _ = self.recheck.notified() => { fresh = true; true },
                    _ = tokio::time::sleep(interval.saturating_sub(elapsed)) => recently_used(),
                    changed = network.changed() => {
                        if changed.is_err() { return; }
                        // Decide after wait_for has consumed the return online.
                        check_wake = true;
                        fresh = true;
                        recently_used()
                    }
                };
                elapsed = Duration::ZERO;
                continue;
            }
            let path = state
                .upgrade()
                .map(|s| s.probe_path.load(Ordering::Acquire));
            let round = async {
                let mut jobs = JoinSet::new();
                let mut times = vec![None; self.entries.len()];
                let resolver = state.upgrade()?.resolver().ok()?;
                for (idx, (_, exit)) in self.entries.iter().enumerate() {
                    let Exit::Proxy(n) = exit.selected() else {
                        continue;
                    };
                    let (n, target, dns) = (n.clone(), target.clone(), resolver.clone());
                    let permit = slots.clone().acquire_owned().await.ok()?;
                    let measurement = measurements[idx].clone();
                    jobs.spawn(async move {
                        let _permit = permit;
                        let mut saved = measurement.lock().await;
                        if let Some((when, delay)) = *saved {
                            if !fresh && when.elapsed() < Duration::from_secs(2) {
                                return (idx, delay);
                            }
                        }
                        let measured =
                            timeout(Duration::from_secs(5), target.check(&n, Some(&dns)))
                                .await
                                .ok()
                                .and_then(Result::ok);
                        n.record_probe(measured, path.unwrap_or_default());
                        *saved = Some((Instant::now(), measured));
                        (idx, measured)
                    });
                }
                while let Some(result) = jobs.join_next().await {
                    if let Ok((i, value)) = result {
                        times[i] = value
                    }
                }
                Some(times)
            };
            let times = tokio::select! {
                biased;
                changed=network.changed()=>{if changed.is_err(){return} fresh = true; continue},
                result=round=>{let Some(times)=result else{return}; times}
            };
            checked_path = path;
            let mut transition = false;
            if desktop_auto {
                if times.iter().all(Option::is_none) {
                    if let Some(s) = state.upgrade() {
                        if let Some(d) = &s.desktop {
                            d.readiness.all_dead(&s);
                        }
                    }
                }
                for ((_, exit), delay) in self.entries.iter().zip(&times) {
                    if let Exit::Proxy(n) = exit {
                        transition |= n.record_health(delay.is_some());
                    }
                }
            }
            if let Some(s) = state.upgrade().filter(|s| s.follows_by_closing()) {
                let p = s.policy.read().unwrap();
                let old = crate::engine::choices(&p);
                let available = times.iter().any(Option::is_some);
                if self.update(times) && available && *s.network.borrow() {
                    s.retire_changes(old, &p);
                }
            } else if self.update(times) || transition {
                let Some(state) = state.upgrade() else { return };
                state.reload.send_replace(());
            }
            run = false;
            fresh = false;
            elapsed = Duration::ZERO;
        }
    }
}

pub fn schedule(
    handle: &tokio::runtime::Handle,
    state: &Arc<State>,
    groups: &HashMap<String, Arc<Group>>,
) -> JoinSet<()> {
    let mut jobs = JoinSet::new();
    let slots = Arc::new(Semaphore::new(4));
    let mut cache = HashMap::<_, ProbeSlot>::new();
    for group in groups.values() {
        let Some(target) = &group.target else {
            continue;
        };
        let measurements = group
            .entries
            .iter()
            .map(|(name, exit)| {
                if matches!(exit, Exit::Proxy(_)) {
                    cache.entry((target, name)).or_default().clone()
                } else {
                    ProbeSlot::default()
                }
            })
            .collect();
        jobs.spawn_on(
            group.clone().run(
                Arc::downgrade(state),
                slots.clone(),
                measurements,
                state.network.subscribe(),
                state.desktop.is_some(),
            ),
            handle,
        );
    }
    jobs
}

/// Snapshot a single adapter. Running a manual check neither changes a
/// selector nor holds the platform lifecycle lock across network I/O.
/// The timeout is the instance's `Budget::probe_timeout`: a manual delay
/// test, as opposed to the groups' own health checks.
pub struct Probe(
    pub(crate) Arc<Node>,
    pub(crate) Option<Arc<crate::dns::Resolver>>,
    pub(crate) Duration,
    pub(crate) u64,
);

impl Probe {
    pub fn from_link(link: &str) -> Option<Self> {
        if link.len() > 16384 || link.contains(['\n', '\r', '\0']) {
            return None;
        }
        let mut node = crate::import::link(link.trim())?;
        node["name"] = json!("probe");
        let document = json!({"version":1,"nodes":[node],"rules":"MATCH,REJECT"});
        let p = crate::policy::Policy::compile(&document.to_string()).ok()?;
        p.nodes
            .get("probe")
            .cloned()
            .map(|node| Self(node, None, p.platform.budget.probe_timeout, 0))
    }

    pub fn run(self, url: &str) -> io::Result<u64> {
        static LIMIT: Semaphore = Semaphore::const_new(4);
        let target = Target::parse(url).ok_or(ErrorKind::InvalidInput)?;
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(ErrorKind::WouldBlock.into());
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = rt.block_on(async {
            timeout(self.2, async {
                let _slot = LIMIT.acquire().await.map_err(|_| ErrorKind::Interrupted)?;
                target.check(&self.0, self.1.as_deref()).await
            })
            .await
        });
        rt.shutdown_background();
        let measured = result.unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()));
        self.0.record_probe(measured.as_ref().ok().copied(), self.3);
        measured
    }
}

impl Node {
    pub fn record_probe(&self, delay: Option<u64>, path: u64) {
        // A zero delay means a completed but failed probe to the clients.
        // An absent sample means this node has never been tested.
        let mut history = self.last_probe.lock().unwrap();
        // A late completion from the previous network cannot replace a newer path.
        if !matches!(history.sample, Some((_, _, newer)) if newer > path) {
            history.sample = Some((crate::control::now(), delay.unwrap_or(0), path));
        }
    }

    pub fn record_health(&self, ok: bool) -> bool {
        let previous = self
            .failures
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(if ok { 0 } else { n.saturating_add(1) })
            })
            .unwrap();
        if ok {
            previous >= 2
        } else {
            previous == 1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    fn config() -> Value {
        json!({"version":1, "nodes":[
            {"name":"a","type":"http","server":"127.0.0.1","port":1234},
            {"name":"b","type":"socks5","server":"127.0.0.1","port":2345},
            {"name":"c","type":"socks5","server":"127.0.0.1","port":3456}
        ],"groups":[{"name":"auto","type":"url-test","members":["a","b","c"],"url":"http://local.invalid/test"}],
        "rules":"MATCH,auto"})
    }

    // PL1: a group's default interval and a manual probe's timeout are the
    // compiling instance's `Budget` (tests/conformance checks the values).
    #[test]
    fn default_intervals_and_probe_timeout_come_from_the_platform() {
        use crate::platform::{Platform, Target};
        let mut cfg = config();
        cfg["groups"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"backup","type":"fallback","members":["a","b"],"url":"http://local.invalid/test"}));
        for target in Target::ALL {
            let platform = Platform::for_target(target);
            let policy = Policy::compile_for(&cfg.to_string(), platform).unwrap();
            assert_eq!(
                policy.groups["auto"].interval.as_secs(),
                platform.budget.url_test_interval_secs,
                "{target:?}"
            );
            assert_eq!(
                policy.groups["backup"].interval.as_secs(),
                platform.budget.fallback_interval_secs,
                "{target:?}"
            );
        }
        let mut cfg = config();
        cfg["platform"] = json!({"urlTestIntervalSecs":60});
        let policy = Policy::compile(&cfg.to_string()).unwrap();
        assert_eq!(policy.groups["auto"].interval.as_secs(), 60);
        // A reload keeps the running platform.
        cfg["platform"] = json!({"urlTestIntervalSecs":90});
        let next = Policy::compile_update(&cfg.to_string(), Some(&policy)).unwrap();
        assert_eq!(next.groups["auto"].interval.as_secs(), 60);
        let probe = Probe::from_link("socks5://127.0.0.1:9#x").unwrap();
        assert_eq!(probe.2, Platform::current().budget.probe_timeout);
    }

    #[test]
    fn mobile_wake_reuses_only_recent_healthy_measurements_on_the_same_path() {
        use crate::platform::{Platform, Target};
        for target in Target::ALL {
            let platform = Platform::for_target(target);
            let policy = Policy::compile_for(&config().to_string(), platform).unwrap();
            let g = &policy.groups["auto"];
            let window = platform.wake_probe_reuse();
            let age = |ms, same| g.reusable_age(g.measured_at() as u64 + ms, window, same);
            assert_eq!(age(10, true), None);
            g.update(vec![Some(10); 3]);
            let mobile = matches!(target, Target::Ios | Target::Android);
            assert_eq!(age(1000, true), mobile.then_some(Duration::from_secs(1)));
            assert_eq!(age(1000, false), None);
            assert_eq!(age(60_000, true), None);
            g.update(vec![None; 3]);
            assert_eq!(age(1000, true), None);
        }
        let mut cfg = config();
        cfg["groups"][0]["interval"] = json!(5);
        let platform = Platform::for_target(Target::Ios);
        let policy = Policy::compile_for(&cfg.to_string(), platform).unwrap();
        let g = &policy.groups["auto"];
        g.update(vec![Some(10); 3]);
        let now = g.measured_at() as u64;
        assert_eq!(
            g.reusable_age(now + 5000, platform.wake_probe_reuse(), true),
            None
        );
        assert_eq!(
            g.reusable_age(now - 1, platform.wake_probe_reuse(), true),
            None
        );
    }

    #[tokio::test]
    async fn idle_automatic_group_wakes_once_only_for_stale_results() {
        let policy = Policy::compile(&config().to_string()).unwrap();
        let group = &policy.groups["auto"];
        let notified = || futures_util::FutureExt::now_or_never(group.recheck.notified()).is_some();
        group.touch();
        assert!(!notified());
        group.update(vec![Some(1); 3]);
        group.last_use.store(0, Ordering::Relaxed);
        group.touch();
        assert!(!notified());
        group.last_use.store(0, Ordering::Relaxed);
        group.measured.store(1, Ordering::Relaxed);
        group.touch();
        assert!(notified());
        group.touch();
        assert!(!notified());
    }

    #[test]
    fn an_automatic_group_used_only_as_an_entry_counts_as_used() {
        let mut cfg = config();
        cfg["nodes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"land","type":"socks5","server":"127.0.0.2","port":1080,"dialer-proxy":"auto"}));
        cfg["rules"] = json!("MATCH,land");
        let policy = Policy::compile(&cfg.to_string()).unwrap();
        let group = &policy.groups["auto"];
        let land = &policy.nodes["land"];
        assert_eq!(group.last_use.load(Ordering::Relaxed), 0);
        assert!(land.entry_node().unwrap().is_some());
        assert_ne!(group.last_use.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn tolerance_and_udp_selection_are_independent() {
        let policy = Policy::compile(&config().to_string()).unwrap();
        let g = &policy.groups["auto"];
        let name = || {
            let Exit::Proxy(node) = g.udp_member() else {
                panic!()
            };
            node.name.as_str()
        };
        assert_eq!(g.tolerance, 100);
        assert_eq!(
            g.interval.as_secs(),
            crate::platform::Platform::current()
                .budget
                .url_test_interval_secs
        );
        assert_eq!(g.allowance("a"), Duration::from_secs(2));
        assert!(g.update(vec![Some(150), Some(100), Some(50)]));
        assert!(!g.update(vec![Some(150), Some(100), Some(50)]));
        assert_eq!(g.status()["selected"], "a");
        assert_eq!(name(), "c");
        assert_eq!(g.allowance("a"), Duration::from_millis(800));
        g.update(vec![Some(151), Some(50), Some(100)]);
        assert_eq!(g.status()["selected"], "b");
        assert_eq!(name(), "b");
        g.update(vec![Some(10), None, None]);
        assert_eq!(name(), "a");
    }

    #[test]
    fn retry_never_includes_a_direct_exit_or_skips_reject() {
        for (extra, expected) in [("DIRECT", 1), ("REJECT", 0)] {
            let mut cfg = config();
            cfg["groups"][0]["members"] = json!(["a", "b", extra]);
            let policy = Policy::compile(&cfg.to_string()).unwrap();
            let group = &policy.groups["auto"];
            assert_eq!(group.alternatives(&policy.nodes["a"]).len(), expected);
            assert!(!group.can_be_entry());
        }
    }
}
