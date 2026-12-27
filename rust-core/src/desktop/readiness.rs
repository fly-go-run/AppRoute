// N2/N3/N4. Host opt-in only. One generation owns the current recovery
// window and direct probe. Neither a late answer nor an old timer can change
// the state of a newer network, or keep a stopped core alive.
use crate::engine::State;
use std::{
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, task::JoinHandle, time::timeout};

const WINDOW: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Default, PartialEq)]
enum Answer {
    #[default]
    Ready,
    Redirect,
    Failed,
}

#[derive(Default)]
struct Progress {
    checking: bool,
    answer: Answer,
    failures: u8,
}

impl Progress {
    fn status(&self) -> &'static str {
        if self.checking {
            return "checking";
        }
        match self.answer {
            Answer::Ready => "online",
            Answer::Redirect => "needsLogin",
            Answer::Failed => "noInternet",
        }
    }

    fn record(&mut self, result: Answer) {
        // A single slow startup probe should never flash a network warning.
        if !self.checking && result == Answer::Failed && self.failures == 0 {
            self.failures = 1;
            return;
        }
        self.answer = result;
        self.failures = u8::from(result == Answer::Failed);
        if result == Answer::Ready {
            self.checking = false;
        }
    }
}

#[derive(Default)]
struct Session {
    enabled: bool,
    generation: u64,
    task: Option<JoinHandle<()>>,
    progress: Progress,
    last_start: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Monitor(Mutex<Session>);

impl Monitor {
    pub fn status(&self) -> &'static str {
        self.0.lock().unwrap().progress.status()
    }

    pub fn enable(&self, state: &Arc<State>, handle: &Handle) {
        let mut session = self.0.lock().unwrap();
        if session.enabled {
            return;
        }
        session.enabled = true;
        if *state.network.borrow() {
            session.start(state, handle, "startup");
        }
    }

    pub fn network(
        &self,
        state: &Arc<State>,
        handle: &Handle,
        changed: bool,
        change: crate::control::NetworkChange,
    ) {
        let mut session = self.0.lock().unwrap();
        if !session.enabled {
            return;
        }
        use crate::control::NetworkChange;
        if change == NetworkChange::Offline {
            session.cancel();
        } else if changed || matches!(change, NetworkChange::Same | NetworkChange::Other) {
            session.start(state, handle, "network-change");
        }
    }

    pub fn all_dead(&self, state: &Arc<State>) {
        let mut session = self.0.lock().unwrap();
        if session.enabled
            && *state.network.borrow()
            && session.task.is_none()
            && session
                .last_start
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
        {
            session.start(state, &Handle::current(), "all-nodes-failed");
        }
    }
}

impl Session {
    fn cancel(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.progress = Progress::default();
    }

    fn start(&mut self, state: &Arc<State>, handle: &Handle, trigger: &'static str) {
        self.cancel();
        let generation = self.generation;
        self.last_start = Some(Instant::now());
        self.progress.checking = trigger == "network-change";
        let checking = self.progress.checking;
        let weak = Arc::downgrade(state);
        self.task = Some(handle.spawn(async move {
            if let Some(state) = weak.upgrade() {
                state
                    .book
                    .diagnostic("probe-start", serde_json::json!({"trigger":trigger}));
            }
            let probe = run(weak.clone(), generation, trigger);
            tokio::pin!(probe);
            if checking {
                tokio::select! {
                    _ = tokio::time::sleep(WINDOW) => {
                        if update(&weak, generation, None).is_none() { return; }
                    }
                    _ = &mut probe => return,
                }
            }
            probe.await;
        }));
    }
}

// None is the quiet-window timer. Wake group schedulers on its expiry, or
// on success after a real outage. Startup success needs no second sweep.
fn update(state: &Weak<State>, generation: u64, answer: Option<Answer>) -> Option<bool> {
    let state = state.upgrade()?;
    let mut session = state.desktop.as_ref()?.readiness.0.lock().ok()?;
    if session.generation != generation {
        return None;
    }
    let recovering = session.progress.checking || session.progress.answer != Answer::Ready;
    if let Some(result) = answer {
        session.progress.record(result);
        if result == Answer::Ready {
            session.task = None;
        }
    } else {
        session.progress.checking = false;
    }
    let checking = session.progress.checking;
    drop(session);
    if recovering && (answer.is_none() || answer == Some(Answer::Ready)) {
        if let Ok(dns) = state.resolver() {
            dns.clear_cache();
        }
        state.network.send_if_modified(|online| *online);
    }
    Some(checking)
}

async fn run(state: Weak<State>, generation: u64, trigger: &'static str) {
    let start = Instant::now();
    while let Some(dns) = state.upgrade().and_then(|s| s.resolver().ok()) {
        let began = Instant::now();
        let result =
            match timeout(Duration::from_secs(2), crate::subscription::readiness(&dns)).await {
                Ok(Ok(true)) => Answer::Ready,
                Ok(Ok(false)) => Answer::Redirect,
                _ => Answer::Failed,
            };
        let Some(checking) = update(&state, generation, Some(result)) else {
            return;
        };
        if let Some(state) = state.upgrade() {
            let verdict = match result {
                Answer::Ready => "ok",
                Answer::Redirect => "redirect",
                Answer::Failed => "failed",
            };
            state.book.diagnostic("probe-result",serde_json::json!({
                "trigger":trigger,"elapsedMs":began.elapsed().as_millis() as u64,"result":verdict
            }));
        }
        if result == Answer::Ready {
            return;
        }
        let seconds = if checking {
            1
        } else if start.elapsed().as_secs() < 600 {
            5
        } else {
            30
        };
        tokio::time::sleep(Duration::from_secs(seconds)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_is_quiet_until_second_failure_and_redirect_is_decisive() {
        let mut p = Progress::default();
        p.record(Answer::Failed);
        assert_eq!(p.status(), "online");
        p.record(Answer::Failed);
        assert_eq!(p.status(), "noInternet");
        p.record(Answer::Redirect);
        assert_eq!(p.status(), "needsLogin");
        p.record(Answer::Ready);
        assert_eq!(p.status(), "online");
    }

    #[test]
    fn recovery_waits_for_window_or_first_success() {
        let mut p = Progress {
            checking: true,
            ..Default::default()
        };
        p.record(Answer::Redirect);
        assert_eq!(p.status(), "checking");
        p.checking = false;
        assert_eq!(p.status(), "needsLogin");
        p.checking = true;
        p.record(Answer::Ready);
        assert_eq!(p.status(), "online");
    }
}
