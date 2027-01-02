//! Changes an agent makes (AG1 step 3). A change that touches traffic waits
//! for `keep`: it is written down first, then takes effect, and the daemon
//! takes it back at the deadline, or as soon as it starts again. Taking back
//! is the change reversed on the settings of that moment, so what the owner
//! did meanwhile in the Web UI or config.yaml stays.
use super::{
    agent::{self, clean, Devices, Failure},
    config::{Config, Loaded},
    edits::{self, Edits, Write},
    effect::{self, Side},
    gateway::{of, Gateway, MODE_FILE},
    managed::{Change, Fault, Ledger, Outcome},
    patch::{Choice, Patch, Settings},
    Table,
};
use crate::{control::now, desktop, engine::State, policy::Policy, sources::Pass};
use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

/// How long a change waits for a reload under way, which may be downloading.
const TURN: Duration = Duration::from_secs(10);
/// For the checks of `keep`, within the controller's 30 s a request.
const CHECKS: Duration = Duration::from_secs(22);
/// Between the attempts to take a change back.
const RETRIES: [u64; 7] = [1, 2, 5, 5, 10, 15, 30];

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Options {
    pub dry_run: bool,
    /// Seconds.
    pub window: u64,
}

fn chosen(p: &Policy) -> impl Fn(&str) -> Option<String> + '_ {
    |group| Some(p.groups.get(group)?.selected_name().to_owned())
}

fn new_id() -> String {
    const LETTERS: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut raw = [0u8; 6];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw);
    let letter = |b: &u8| LETTERS[*b as usize % LETTERS.len()] as char;
    std::iter::once('c').chain(raw.iter().map(letter)).collect()
}

/// For `logread`: what happened to which change, never what it says.
fn log(change: &Change, what: &str) {
    eprintln!("rabbod: ctl {} {}: {what}", change.command, change.id);
}

fn unsaved() -> Failure {
    Failure::new(
        "not_saved",
        "写不了 managed.json，没有改动",
        "检查 /etc 的剩余空间和是否只读",
    )
}
fn edited_by_hand() -> Failure {
    Failure::new(
        "conflict",
        "managed.json 被手动改过，还没有加载",
        "没有任何改动。请用户在 Web UI 里重新加载后再试",
    )
}
fn faulty(fault: &Fault) -> Failure {
    Failure::new(
        "conflict",
        "managed.json 有问题，不能修改设置",
        &fault.text(),
    )
}
fn unknown() -> Failure {
    Failure::new(
        "not_found",
        "没有这项改动",
        "运行 rabbod ctl status 查看待保留的改动，logread -e rabbod 查看以前的",
    )
}

impl Ledger {
    /// What `status` and the answers say about the waiting change.
    pub fn waiting(&self) -> Option<Value> {
        let c = self.change.as_ref()?;
        Some(
            json!({"id":c.id,"command":c.command,"state":"pending","deadline":agent::iso(c.deadline)}),
        )
    }

    /// The settings a start runs with: without the change that was waiting.
    pub fn recover(&self, cfg: &mut Config) {
        if let Some(change) = &self.change {
            let (settings, _) = change.patch.undo(&cfg.settings(), |_| None);
            cfg.managed = settings.managed;
            cfg.mode = settings.mode;
        }
    }
}

impl Config {
    fn settings(&self) -> Settings {
        Settings {
            managed: self.managed.clone(),
            mode: self.mode.clone(),
            choice: None,
        }
    }
}

/// The reloads that download let an undo go first: it must not wait for a
/// node that no longer answers.
struct Urgent<'a>(&'a tokio::sync::watch::Sender<u32>);
impl<'a> Urgent<'a> {
    fn new(urgent: &'a tokio::sync::watch::Sender<u32>) -> Self {
        urgent.send_modify(|n| *n += 1);
        Self(urgent)
    }
}
impl Drop for Urgent<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl Gateway {
    /// The devices whose entry here config.yaml has overruled since.
    pub(super) fn overridden(&self) -> Vec<std::net::IpAddr> {
        let cfg = self.cfg.read().unwrap();
        let all = cfg.managed.devices.iter().map(|d| d.address);
        all.filter(|ip| cfg.covering(*ip).is_some()).collect()
    }

    /// Nothing is changed while the file is not in effect as it stands: what
    /// runs is not all of it, and would be written over it.
    fn sound(&self) -> Result<(), Failure> {
        let ledger = self.ledger.lock().unwrap();
        ledger.fault.as_ref().map_or(Ok(()), |f| Err(faulty(f)))
    }

    /// The configuration to take a change out of: the one in effect, with
    /// what the owner has put in managed.json and not loaded yet.
    fn latest(&self) -> Config {
        let mut cfg = self.cfg.read().unwrap().clone();
        if let Ok(Some((managed, _))) = self.ledger.lock().unwrap().edited() {
            cfg.managed = managed;
        }
        cfg
    }

    /// Compiles `settings` beside the policy in effect, from the running
    /// configuration and what is on disk.
    async fn staged(
        &self,
        settings: &Settings,
        running: &Arc<Policy>,
        pass: Pass<'_>,
    ) -> Result<Loaded, String> {
        let mut cfg = self.cfg.read().unwrap().clone();
        cfg.managed = settings.managed.clone();
        cfg.mode = settings.mode.clone();
        let (loaded, cache) = cfg.stage(pass, false, Some(running.clone())).await?;
        if matches!(pass, Pass::Load) {
            let _ = cache.commit().await;
        }
        // The nodes are the same: so are the addresses that bypass the core.
        if let (Some(old), Some(new)) = (Table::of(running), Table::of(&loaded.policy)) {
            *new.ips.write().unwrap() = old.ips.read().unwrap().clone();
        }
        Ok(loaded)
    }

    /// Puts the settings into effect. What of them already is stays as it is.
    async fn put(
        &self,
        state: &Arc<State>,
        running: &Arc<Policy>,
        next: &Settings,
        loaded: Option<Loaded>,
        pass: Pass<'_>,
    ) -> Result<(), String> {
        let (managed, mode) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.managed != next.managed, cfg.mode != next.mode)
        };
        if managed || mode {
            let loaded = match loaded {
                Some(loaded) => loaded,
                None => self.staged(next, running, pass).await?,
            };
            self.publish(state, loaded, mode)?;
        }
        if let Some(Choice { group, after, .. }) = &next.choice {
            state.select(group, running.subscriptions.moved(after))?;
        }
        Ok(())
    }

    pub(super) async fn submit(
        &self,
        state: &Arc<State>,
        write: Write,
        options: Options,
    ) -> Result<Value, Failure> {
        let _turn = match options.dry_run {
            true => None,
            false => {
                let turn = tokio::time::timeout(TURN, self.updates.lock()).await;
                Some(turn.map_err(|_| {
                    Failure::new("busy", "rabbod 正在重新加载", "稍后再试，没有任何改动")
                })?)
            }
        };
        self.sound()?;
        if !options.dry_run {
            let ledger = self.ledger.lock().unwrap();
            if let Some(change) = &ledger.change {
                let hint = format!(
                    "先运行 rabbod ctl keep {0} 或 rabbod ctl revert {0}",
                    change.id
                );
                return Err(Failure::new("busy", "上一项改动还没结束", &hint).about(&change.id));
            }
            if !matches!(ledger.edited(), Ok(None)) {
                return Err(edited_by_hand());
            }
        }
        let running = state.policy.read().unwrap().clone();
        let p = &*running;
        let cfg = self.cfg.read().unwrap().clone();
        let names = agent::names(self, p);
        let devices = Devices::new(self, p);
        let edits = Edits {
            cfg: &cfg,
            policy: p,
            names: &names,
            devices: &devices,
        };
        let (next, undoes) = match &write {
            Write::Undo(id) => (self.undoing(id, &cfg, p)?, Some(id.clone())),
            write => (edits.apply(write)?, None),
        };
        let patch = Patch::between(&edits.settings(), &next);
        if patch.is_empty() {
            return Ok(json!({"changed":false}));
        }

        let loaded = self.staged(&next, &running, Pass::Cached).await;
        let mut loaded = loaded.map_err(|e| match &write {
            Write::AddRule { .. } => edits::bad_rule(),
            _ => Failure::new(
                "invalid_rule",
                "这项改动不能用",
                &format!("没有任何改动：{}", clean(&e)),
            ),
        })?;
        state.dress(&mut loaded.policy, p);
        if let Some(Choice { group, after, .. }) = &next.choice {
            let group = loaded.policy.groups.get(group);
            let chosen = group.map(|g| g.select(after));
            if !matches!(chosen, Some(Ok(_))) {
                return Err(Failure::new(
                    "conflict",
                    "这个组里已经没有它",
                    "没有任何改动",
                ));
            }
        }
        let gone = loaded.policy.missing_targets.iter();
        if let Some(name) = gone.into_iter().find(|t| !p.missing_targets.contains(*t)) {
            let message = format!("目标 {} 已经不存在", names.label(name));
            return Err(Failure::new("invalid_rule", &message, "没有任何改动"));
        }

        let (old, new) = (
            Side {
                cfg: &cfg,
                policy: p,
            },
            Side {
                cfg: &loaded.cfg,
                policy: &loaded.policy,
            },
        );
        let concerns = effect::concerns(&patch, &old, &new, &devices);
        let touches = effect::touches(&patch, &old, &new);
        let (sampled, moves) = effect::sample(state, p, &loaded.policy).await;
        let mut answer = json!({"changed":true,
            "changes":edits::changes(&patch, &names, &devices),
            "needsConfirmation":concerns,"touchesTraffic":touches,
            "preview":effect::preview((sampled, &moves), p, &loaded.policy, &names, &devices)});
        if options.dry_run {
            return Ok(answer);
        }
        if !concerns.is_empty() {
            return Err(refusal(&concerns));
        }

        let at = now();
        let change = Change {
            id: new_id(),
            command: write.command().into(),
            at,
            deadline: at + options.window * 1000,
            exits: effect::exits(&patch, &moves),
            patch,
            undoes,
        };
        let id = change.id.clone();
        let before = {
            let mut ledger = self.ledger.lock().unwrap();
            let before = (ledger.change.clone(), ledger.history.clone());
            if touches {
                ledger.change = Some(change.clone());
            } else {
                ledger.keep(change.clone());
            }
            if ledger.save(&next.managed).is_err() {
                (ledger.change, ledger.history) = before;
                return Err(unsaved());
            }
            before
        };
        let done = self.put(state, &running, &next, Some(loaded), Pass::Cached);
        if let Err(e) = done.await {
            let mut ledger = self.ledger.lock().unwrap();
            (ledger.change, ledger.history) = before;
            let _ = ledger.save(&cfg.managed);
            log(&change, "not applied");
            return Err(Failure::new(
                "invalid_rule",
                "这项改动没能生效，已恢复原样",
                &clean(&e),
            ));
        }
        answer["change"] = json!(id);
        if touches {
            answer["state"] = json!("pending");
            answer["deadline"] = json!(agent::iso(change.deadline));
            log(&change, "waiting to be kept");
            watch(state, id, Duration::from_secs(options.window));
        } else {
            answer["state"] = json!("kept");
            log(&change, "kept");
        }
        Ok(answer)
    }

    /// The settings without a change that was kept.
    fn undoing(&self, id: &str, cfg: &Config, p: &Policy) -> Result<Settings, Failure> {
        let ledger = self.ledger.lock().unwrap();
        if ledger.change.as_ref().is_some_and(|c| c.id == id) {
            let hint = format!("用 rabbod ctl revert {id}");
            return Err(Failure::new("conflict", "这项改动还没保留", &hint).about(id));
        }
        let Some(change) = ledger.kept(id) else {
            return Err(match ledger.outcome(id) {
                Some(Outcome::Reverted) => {
                    Failure::new("conflict", "改动已经撤回", "不用再撤销").about(id)
                }
                _ => unknown(),
            });
        };
        let (next, conflicts) = change.patch.undo(&cfg.settings(), chosen(p));
        if !conflicts.is_empty() {
            return Err(Failure::new("conflict", "之后又改过，无法撤销", "没有任何改动").about(id));
        }
        Ok(next)
    }

    /// The change that waits under this id, or why there is none.
    fn waiting(&self, id: &str) -> Result<Change, Failure> {
        let ledger = self.ledger.lock().unwrap();
        if let Some(change) = ledger.change.as_ref().filter(|c| c.id == id) {
            return Ok(change.clone());
        }
        Err(match ledger.outcome(id) {
            None => unknown(),
            Some(Outcome::Reverted) => {
                Failure::new("conflict", "改动已经撤回", "需要的话重新执行").about(id)
            }
            Some(Outcome::Kept) => {
                let hint = format!("用 rabbod ctl undo {id}");
                Failure::new("conflict", "这项改动已经保留", &hint).about(id)
            }
        })
    }
    fn outcome(&self, id: &str) -> Option<Outcome> {
        let ledger = self.ledger.lock().unwrap();
        let waits = ledger.change.as_ref().is_some_and(|c| c.id == id);
        ledger.outcome(id).filter(|_| !waits)
    }

    pub(super) async fn keep(
        &self,
        state: &Arc<State>,
        id: &str,
        verify: &[(String, u16)],
    ) -> Result<Value, Failure> {
        let kept = json!({"change":id,"state":"kept"});
        if self.outcome(id) == Some(Outcome::Kept) {
            return Ok(kept);
        }
        self.sound()?;
        let change = self.waiting(id)?;
        let broken = self.check(state, &change, verify).await?;
        if !broken.is_empty() {
            return Err(Failure::new(
                "verify_failed",
                &format!("新连接不通：{}", broken.join("、")),
                "改动还没有保留，到期会自动撤回",
            )
            .about(id));
        }
        let _turn = self.updates.lock().await;
        let change = self.waiting(id)?;
        let content = self.cfg.read().unwrap().managed.clone();
        let mut ledger = self.ledger.lock().unwrap();
        if !matches!(ledger.edited(), Ok(None)) {
            return Err(edited_by_hand().about(id));
        }
        let before = ledger.history.clone();
        ledger.change = None;
        ledger.keep(change.clone());
        if ledger.save(&content).is_err() {
            ledger.change = Some(change);
            ledger.history = before;
            return Err(Failure::new(
                "not_saved",
                "写不了 managed.json，改动没有保留",
                "检查 /etc 的剩余空间和是否只读；到期会自动撤回",
            )
            .about(id));
        }
        ledger.end(id, Outcome::Kept);
        log(&change, "kept");
        Ok(kept)
    }

    /// What does not answer over new connections: the exits the change uses
    /// and the hosts to verify, those as the device it is about.
    async fn check(
        &self,
        state: &Arc<State>,
        change: &Change,
        verify: &[(String, u16)],
    ) -> Result<Vec<String>, Failure> {
        let _permit = agent::permit(self)?;
        let policy = state.policy.read().unwrap().clone();
        let p = &*policy;
        let (names, devices) = (agent::names(self, p), Devices::new(self, p));
        let source = match change.patch.devices.as_slice() {
            [one] => one.key().parse().ok(),
            _ => None,
        };
        let (names, devices) = (&names, &devices);
        let exits = change.exits.iter().map(|exit| {
            let exit = p.subscriptions.moved(exit);
            (format!("出口 {}", names.label(exit)), Some(exit), None)
        });
        let hosts = verify
            .iter()
            .map(|(host, port)| (clean(host), None, Some((host.as_str(), *port))));
        let deadline = tokio::time::Instant::now() + CHECKS;
        let checks = exits
            .chain(hosts)
            .map(|(label, exit, host)| async move {
                let probe = async {
                    if let Some(exit) = exit {
                        let works = agent::works(state, p, exit).await;
                        return (!works).then(|| label.clone());
                    }
                    let (host, port) = host?;
                    let to = (host, port, false);
                    let verdict = match agent::why(state, p, names, devices, to, source).await {
                        Ok(v) => v["verdict"].as_str().unwrap_or("unknown").to_owned(),
                        Err(_) => "no_response".into(),
                    };
                    (verdict != "reachable").then(|| format!("{label}（{verdict}）"))
                };
                let late = || Some(format!("{label}（timeout）"));
                let result = tokio::time::timeout_at(deadline, probe).await;
                result.unwrap_or_else(|_| late())
            })
            .collect::<Vec<_>>();
        let results: Vec<_> = stream::iter(checks).buffered(16).collect().await;
        Ok(results.into_iter().flatten().collect())
    }

    pub(super) async fn revert(&self, state: &Arc<State>, id: &str) -> Result<Value, Failure> {
        let done =
            |conflicts: Vec<&str>| json!({"change":id,"state":"reverted","conflicts":conflicts});
        if self.outcome(id) == Some(Outcome::Reverted) {
            return Ok(done(Vec::new()));
        }
        self.sound()?;
        self.waiting(id)?;
        match self.take_back(state, id, Pass::Cached).await {
            Ok(conflicts) => Ok(done(conflicts)),
            Err(_) => {
                watch(state, id.to_owned(), Duration::from_secs(1));
                Err(Failure::new(
                    "no_response",
                    "这次没能撤回，rabbod 会继续重试",
                    "过几秒用 rabbod ctl status 查看",
                )
                .about(id))
            }
        }
    }

    /// Takes the waiting change out of the settings in effect. Answers what
    /// somebody changed since, which stays. Nothing when it has ended.
    async fn take_back(
        &self,
        state: &Arc<State>,
        id: &str,
        pass: Pass<'_>,
    ) -> Result<Vec<&'static str>, String> {
        let _urgent = Urgent::new(&self.urgent);
        let _turn = self.updates.lock().await;
        let Ok(change) = self.waiting(id) else {
            return Ok(Vec::new());
        };
        let running = state.policy.read().unwrap().clone();
        let patch = follow(&change.patch, &running);
        let mut cfg = self.cfg.read().unwrap().clone();
        let latest = self.latest();
        if latest.managed != cfg.managed {
            // An edit that does not compile must not hold up the undo.
            let (next, _) = patch.undo(&latest.settings(), |_| None);
            if self.staged(&next, &running, pass).await.is_ok() {
                cfg = latest;
            }
        }
        let (mut next, mut conflicts) = patch.undo(&cfg.settings(), chosen(&running));
        // config.yaml may have taken the device over meanwhile.
        let mut devices = patch.devices.iter();
        if devices.any(|i| i.key().parse().is_ok_and(|ip| cfg.covering(ip).is_some()))
            && !conflicts.contains(&"device")
        {
            conflicts.push("device");
        }
        let choice = next.choice.take();
        self.put(state, &running, &next, None, pass).await?;
        if let Some(c) = choice {
            if state.select(&c.group, &c.after).is_err() {
                conflicts.push("choice");
            }
        }
        let mut ledger = self.ledger.lock().unwrap();
        ledger.change = None;
        ledger.end(id, Outcome::Reverted);
        // The file still has the change then, and the next start takes it
        // back again: that changes nothing more.
        if ledger.save(&next.managed).is_err() {
            eprintln!("rabbod: cannot write managed.json after taking back {id}");
        }
        match conflicts.is_empty() {
            true => log(&change, "taken back"),
            false => {
                let kept = conflicts.join(", ");
                log(&change, &format!("taken back, changed since: {kept}"))
            }
        }
        Ok(conflicts)
    }

    /// At a start, before the first connection, and at a stop: the change
    /// that waits is taken out of every file, so neither this version nor an
    /// older one that knows no managed.json runs with a part of it.
    pub(super) fn settle(&self, state: &State) {
        if let Ok(_turn) = self.updates.try_lock() {
            self.settle_now(state);
        }
    }
    /// With `updates` held.
    pub(super) fn settle_now(&self, state: &State) {
        let Some(change) = self.ledger.lock().unwrap().change.clone() else {
            return;
        };
        let cfg = self.latest();
        let running = state.policy.read().unwrap().clone();
        let patch = follow(&change.patch, &running);
        let (next, _) = patch.undo(&cfg.settings(), chosen(&running));
        let mut done = true;
        if patch.mode.is_some() {
            let file = cfg.home().join(MODE_FILE);
            done &= desktop::write(&file, format!("{}\n", next.mode).as_bytes()).is_ok();
        }
        if let Some(c) = &next.choice {
            // A member that is gone cannot be chosen again.
            let _ = state.select(&c.group, &c.after);
        }
        let mut ledger = self.ledger.lock().unwrap();
        if !done {
            eprintln!("rabbod: cannot write the outbound mode, the change stays noted");
            return;
        }
        ledger.end(&change.id, Outcome::Reverted);
        if ledger.fault.is_some() {
            ledger.set_aside();
            return log(&change, "taken back, still in managed.json");
        }
        ledger.change = None;
        if ledger.save(&next.managed).is_err() {
            eprintln!("rabbod: cannot write managed.json");
        }
        log(&change, "taken back");
    }
}

/// The patch with the names its node choice has now: a subscription may have
/// renamed them (R1).
fn follow(patch: &Patch, p: &Policy) -> Patch {
    let mut patch = patch.clone();
    if let Some(c) = &mut patch.choice {
        c.before = p.subscriptions.moved(&c.before).to_owned();
        c.after = p.subscriptions.moved(&c.after).to_owned();
    }
    patch
}

impl Ledger {
    /// Into the history; the change it undoes leaves it.
    fn keep(&mut self, change: Change) {
        if let Some(undone) = &change.undoes {
            self.history.retain(|c| c.id != *undone);
        }
        self.history.push(change);
    }
}

/// Why a change is the owner's to make (D4).
fn refusal(concerns: &[&str]) -> Failure {
    let mut why = Vec::new();
    if concerns.contains(&effect::GOES_DIRECT) {
        why.push("会让流量改走直连");
    }
    if concerns.contains(&effect::LESS_STRICT) {
        why.push("会取消严格模式或拦截");
    }
    agent::confirm(
        &format!("这项改动{}，没有执行", why.join("，")),
        if concerns.contains(&effect::LESS_STRICT) {
            "请用户自己改 /etc/rabbod 里的 config.yaml 或 managed.json，再重新加载"
        } else {
            "请用户自己在 Web UI 里切换，或改 /etc/rabbod/config.yaml"
        },
    )
}

/// Takes the change back after `delay`, and tries until that works.
fn watch(state: &Arc<State>, id: String, delay: Duration) {
    let weak = Arc::downgrade(state);
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        for attempt in 0usize.. {
            let Some(state) = weak.upgrade() else { return };
            let Some(gateway) = of(&state) else { return };
            // A cache that went missing may be what stands in the way.
            let pass = if attempt == 0 {
                Pass::Cached
            } else {
                Pass::Load
            };
            match gateway.take_back(&state, &id, pass).await {
                Ok(_) => return,
                Err(e) if attempt == 0 => {
                    eprintln!("rabbod: cannot take back {id} yet: {}", clean(&e))
                }
                Err(_) => {}
            }
            drop(state);
            let wait = RETRIES[attempt.min(RETRIES.len() - 1)];
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }
    });
}

#[cfg(test)]
#[path = "changes_tests.rs"]
mod tests;
