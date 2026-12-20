use super::{
    actions::{Program, Store},
    network, State,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Weak;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Definition {
    name: String,
    script: String,
    #[serde(default)]
    argument: String,
    #[serde(default)]
    cron: String,
    #[serde(default)]
    interval: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    web_view: bool,
}

// Compact sets for minute/hour/day/month/weekday. Evaluate in the device time zone.
struct Cron([u64; 5]);
impl Cron {
    fn parse(raw: &str) -> Result<Self, ()> {
        let fields: Vec<_> = raw.split_whitespace().collect();
        let fields = match fields.as_slice() {
            ["0", rest @ ..] if rest.len() == 5 => rest,
            s if s.len() == 5 => s,
            _ => return Err(()),
        };
        let mut masks = [0u64; 5];
        for (i, (min, max)) in [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
            .into_iter()
            .enumerate()
        {
            let number = |s: &str| {
                s.parse::<u32>()
                    .ok()
                    .filter(|n| (min..=max).contains(n))
                    .ok_or(())
            };
            for item in fields[i].split(',') {
                let (range, step) = if let Some((r, s)) = item.split_once('/') {
                    (
                        r,
                        s.parse::<usize>()
                            .ok()
                            .filter(|v| (1..=60).contains(v))
                            .ok_or(())?,
                    )
                } else {
                    (item, 1)
                };
                let (start, end) = if range == "*" {
                    (min, max)
                } else if let Some((a, b)) = range.split_once('-') {
                    (number(a)?, number(b)?)
                } else {
                    let n = number(range)?;
                    (n, if item.contains('/') { max } else { n })
                };
                if start > end {
                    return Err(());
                }
                for n in (start..=end).step_by(step) {
                    masks[i] |= 1u64 << if i == 4 && n == 7 { 0 } else { n };
                }
            }
        }
        Ok(Self(masks))
    }
    fn matches(&self, now: u64) -> bool {
        let t = now as libc::time_t;
        // localtime_r writes into our own buffer. Never use the process-global tm.
        let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
        let tm = unsafe {
            if libc::localtime_r(&t, tm.as_mut_ptr()).is_null() {
                return false;
            }
            tm.assume_init()
        };
        let hit = |i: usize, n: i32| self.0[i] & (1u64 << n) != 0;
        let day = hit(2, tm.tm_mday);
        let weekday = hit(4, tm.tm_wday);
        let calendar = if self.0[2].count_ones() == 31 || self.0[4].count_ones() == 7 {
            day && weekday
        } else {
            day || weekday
        };
        calendar && hit(0, tm.tm_min) && hit(1, tm.tm_hour) && hit(3, tm.tm_mon + 1)
    }
}

#[derive(Default)]
struct Status {
    updated: u64,
    queued: bool,
    running: bool,
    failed: bool,
    title: String,
    content: String,
}

pub(super) struct Job {
    name: String,
    program: Program,
    hosts: Vec<String>,
    web_key: Option<String>,
    cron: Option<Cron>,
    expression: String,
    interval: u64,
    status: Mutex<Status>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Job {
    pub fn compile(
        d: Definition,
        store: Store,
        hosts: Vec<String>,
        limits: super::actions::Limits,
    ) -> Result<Arc<Self>, ()> {
        if d.name.is_empty()
            || d.name.len() > 128
            || d.title.len() > 512
            || d.content.len() > 4096
            || d.cron.len() > 128
            || d.interval > 86400
            || (d.interval != 0 && !d.cron.is_empty())
        {
            return Err(());
        }
        let web_key = if d.web_view {
            use sha2::{Digest, Sha256};
            if !d.cron.is_empty() || d.argument.contains('\0') || d.name.contains('\0') {
                return Err(());
            }
            let payload = [d.name.as_str(), &d.argument, &d.script, &hosts.join(",")].join("\0");
            Some(format!("{:x}", Sha256::digest(payload.as_bytes())))
        } else {
            None
        };
        let program = Program::new(d.script, d.argument, d.name.clone(), store, limits)?;
        let cron = if d.cron.is_empty() {
            None
        } else {
            Some(Cron::parse(&d.cron)?)
        };
        Ok(Arc::new(Self {
            name: d.name,
            program,
            hosts,
            web_key,
            cron,
            expression: d.cron,
            interval: if d.interval == 0 {
                0
            } else {
                d.interval.max(30)
            },
            status: Mutex::new(Status {
                title: d.title,
                content: d.content,
                ..Default::default()
            }),
        }))
    }
    fn due(&self, t: u64) -> Option<&'static str> {
        if self.web_key.is_some() {
            return None;
        }
        let mut s = self.status.lock().ok()?;
        if s.running {
            return None;
        }
        let trigger = if let Some(cron) = &self.cron {
            if !s.queued && (s.updated / 60 == t / 60 || !cron.matches(t)) {
                return None;
            }
            ""
        } else if s.queued {
            "button"
        } else if self.interval > 0 && t.saturating_sub(s.updated) >= self.interval {
            "auto-interval"
        } else {
            return None;
        };
        s.queued = false;
        s.running = true;
        Some(trigger)
    }
    fn run(&self, trigger: &str, state: Weak<State>, identity: [u8; 32]) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut send = |op| {
            let Some(state) = state.upgrade() else {
                return json!({"error":"Stopped"});
            };
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let hosts = self.hosts.clone();
            let task = tokio::spawn(async move {
                let _ = tx.send(network::request(&state, &hosts, &identity, op).await);
            });
            let result =
                rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()));
            task.abort();
            result.unwrap_or_else(|_| json!({"error":"Timeout"}))
        };
        let result = self.program.invoke(
            Value::Null,
            Value::Null,
            trigger,
            &self.expression,
            Some(&mut send),
        );
        if let Ok(mut s) = self.status.lock() {
            s.running = false;
            s.updated = now();
            s.failed = result.is_err();
            if let Ok((v, notice)) = result {
                if let Some(title) = v["title"].as_str() {
                    s.title = title.chars().take(128).collect()
                }
                if let Some(content) = v["content"].as_str().or_else(|| v.as_str()) {
                    s.content = content.chars().take(1024).collect()
                } else if !notice.is_empty() {
                    s.content = notice.chars().take(1024).collect()
                }
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Jobs {
    pub items: Vec<Arc<Job>>,
    signal: Arc<Notify>,
}
impl Jobs {
    pub fn snapshot(&self) -> Value {
        let panels = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, job)| {
                let s = job.status.lock().ok()?;
                Some(json!({
                    "id": i, "name": job.name, "title": s.title, "content": s.content,
                    "updated": s.updated, "failed": s.failed, "running": s.running || s.queued,
                    "scheduled": job.cron.is_some() || job.interval > 0, "webKey": job.web_key
                }))
            })
            .collect();
        Value::Array(panels)
    }
    pub fn web_hosts(&self, index: usize, key: &str) -> Option<&[String]> {
        let job = self.items.get(index)?;
        (job.web_key.as_deref() == Some(key)).then_some(&job.hosts)
    }
    pub fn trigger(&self, index: usize) -> Result<(), ()> {
        let job = self.items.get(index).ok_or(())?;
        if job.web_key.is_some() {
            return Err(());
        }
        let mut s = job.status.lock().map_err(|_| ())?;
        if !s.running {
            s.queued = true;
            self.signal.notify_one();
        }
        Ok(())
    }
    pub fn start(
        this: &Arc<Self>,
        handle: &tokio::runtime::Handle,
        state: Weak<State>,
        identity: [u8; 32],
    ) {
        if this.items.is_empty() {
            return;
        }
        let weak = Arc::downgrade(this);
        let signal = this.signal.clone();
        handle.spawn(async move {
            loop{
                let Some(active)=weak.upgrade() else{return};
                let items=active.items.clone();
                drop(active);
                for job in items {
                    if weak.strong_count()==0 {return}
                    if let Some(trigger) = job.due(now()) {
                        let state = state.clone();
                        let _=tokio::task::spawn_blocking(move || job.run(trigger,state,identity)).await;
                    }
                }
                tokio::select! { _=signal.notified()=>{}, _=tokio::time::sleep(Duration::from_secs(15))=>{} }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cron_fields() {
        let cron = Cron::parse("*/15 8-12,16 * * 1-5").unwrap();
        assert_eq!(cron.0[0].count_ones(), 4);
        assert_eq!(cron.0[1].count_ones(), 6);
        assert!(Cron::parse("0 15 9 * * 7").is_ok());
        for raw in [
            "0 1 *",
            "* 24 * * *",
            "* * 0 * *",
            "*/0 * * * *",
            "* * * * 9",
        ] {
            assert!(Cron::parse(raw).is_err());
        }
    }
}
