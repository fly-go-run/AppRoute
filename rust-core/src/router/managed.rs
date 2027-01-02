//! managed.json (AG1 step 3): what `rabbod ctl` changed, beside config.yaml,
//! which it never writes. One file holds the groups, device policies and
//! rules it added, the change that waits to be kept and the changes that can
//! be undone, so a single rename moves all of them together.
use super::{config::Config, patch::Patch};
use crate::{
    builtin::{POLICY_FOOTER, POLICY_HEADER},
    control::now,
    desktop,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    net::IpAddr,
    path::{Path, PathBuf},
};

const FILE: &str = "managed.json";
const LIMIT: u64 = 4 << 20;
const HISTORY: usize = 20;
const HISTORY_MS: u64 = 7 * 86_400_000;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Group {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub members: Vec<String>,
}

/// A device's policy. One that follows the default has no entry.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Device {
    pub address: IpAddr,
    /// `DIRECT`, `REJECT`, or the node or group it uses.
    pub policy: String,
    #[serde(default)]
    pub strict: bool,
}

/// What the file adds to config.yaml.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Managed {
    pub groups: Vec<Group>,
    pub devices: Vec<Device>,
    pub rules: Vec<String>,
}

/// Why a start went on without some or all of the file (AG1). rabbod-run.sh
/// takes the interception down when the daemon does not start, which sends
/// every device out directly, the strict ones too: worse than the lost
/// changes. The file stays as it is until a reload takes all of it.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Fault {
    /// Its device policies are in effect.
    pub devices: bool,
    /// For `status`.
    reason: String,
    /// For the log and a refused reload.
    pub detail: String,
}

impl Fault {
    fn unread(reason: impl Into<String>, detail: String) -> Self {
        Self {
            devices: false,
            reason: reason.into(),
            detail,
        }
    }
    pub fn text(&self) -> String {
        let (what, reason) = match self.devices {
            true => ("只有设备策略生效", &self.reason),
            false => ("没有生效", &self.reason),
        };
        format!("{FILE} {what}：{reason}。请用户修好或删除它，再重新加载")
    }
}
impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let but = match self.devices {
            true => " but for its device policies",
            false => "",
        };
        write!(f, "{FILE} is not in effect{but}: {}", self.detail)
    }
}

/// Runs a start's `attempt` with everything, or else with the device
/// policies alone, or else with config.yaml alone: what that one fails with
/// is config.yaml's own error.
pub(super) fn start<T>(
    mut cfg: Config,
    attempt: impl Fn(Config) -> Result<T, String>,
) -> Result<(T, Option<Fault>), String> {
    let all = std::mem::take(&mut cfg.managed);
    if all == Managed::default() {
        return attempt(cfg).map(|done| (done, None));
    }
    let with = |managed: Managed| {
        let mut cfg = cfg.clone();
        cfg.managed = managed;
        cfg
    };
    let detail = match attempt(with(all.clone())) {
        Ok(done) => return Ok((done, None)),
        Err(e) => e,
    };
    let reason = match all.clash(&cfg.written_profile()?) {
        Some(name) => format!("策略组 {name} 与 config.yaml 里的重名"),
        None => "里面的内容和 config.yaml 一起用不了".into(),
    };
    let mut fault = Fault {
        devices: true,
        reason,
        detail,
    };
    let devices = Managed {
        devices: all.devices.clone(),
        ..Managed::default()
    };
    if !devices.devices.is_empty() && devices != all {
        if let Ok(done) = attempt(with(devices)) {
            return Ok((done, Some(fault)));
        }
    }
    fault.devices = false;
    attempt(cfg).map(|done| (done, Some(fault)))
}

impl Managed {
    /// A group whose name a group of `profile` has as well.
    fn clash(&self, profile: &Value) -> Option<&str> {
        let own = || profile["groups"].as_array().into_iter().flatten();
        let mut names = self.groups.iter().map(|g| g.name.as_str());
        names.find(|name| own().any(|g| g["name"] == *name))
    }

    /// Appends the groups to a profile. A name the owner uses stays theirs.
    pub fn add_groups(&self, profile: &mut Value) -> Result<(), String> {
        if self.groups.is_empty() {
            return Ok(());
        }
        if let Some(name) = self.clash(profile) {
            return Err(format!(
                "{FILE}: group {name} is in the configuration too, rename one of them"
            ));
        }
        let fields = profile.as_object_mut().ok_or("invalid profile")?;
        let groups = fields.entry("groups").or_insert(Value::Null);
        if groups.is_null() {
            *groups = json!([]);
        }
        let groups = groups.as_array_mut().ok_or("invalid groups")?;
        for g in &self.groups {
            groups.push(json!(g));
        }
        Ok(())
    }

    /// What the compiler would not find, or only name by a line config.yaml
    /// does not have. `known`: the rule sets.
    pub fn check(&self, known: &[String]) -> Result<(), String> {
        self.valid().map_err(|e| format!("{FILE}: {e}"))?;
        for rule in &self.rules {
            let mut fields = rule.split(',').map(str::trim);
            if fields
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("RULE-SET"))
            {
                let set = fields.next().unwrap_or_default();
                if !known.iter().any(|k| k == set) {
                    return Err(format!("{FILE}: a rule needs the rule set {set}"));
                }
            }
        }
        Ok(())
    }

    fn valid(&self) -> Result<(), &'static str> {
        let text = |s: &str| crate::policy::valid_name(s);
        let mut seen = HashSet::new();
        for g in &self.groups {
            if !text(&g.name) || !seen.insert(&g.name) || g.members.is_empty() {
                return Err("invalid group");
            }
        }
        let mut seen = HashSet::new();
        for d in &self.devices {
            if !text(&d.policy)
                || d.address != d.address.to_canonical()
                || !seen.insert(d.address)
                || d.strict && d.policy == "DIRECT"
            {
                return Err("invalid device");
            }
        }
        if self.rules.iter().any(|r| !is_rule(r)) {
            return Err("invalid rule");
        }
        Ok(())
    }
}

/// One line that cannot end the block it stands in, nor hide what follows.
pub(super) fn is_rule(line: &str) -> bool {
    let kind = line.split(',').next().unwrap_or_default().trim();
    line.contains(',')
        && !line.contains(['\n', '\r'])
        && !kind.starts_with('#')
        && !kind.eq_ignore_ascii_case("MATCH")
}

/// Lines whose target may disappear later, with a subscription's node or a
/// group of config.yaml: they then close (`missingTarget` in `status`)
/// instead of keeping the whole policy from compiling.
pub(super) fn closed(lines: impl Iterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = lines.collect();
    if !out.is_empty() {
        out.insert(0, POLICY_HEADER.into());
        out.push(POLICY_FOOTER.into());
    }
    out
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    pub id: String,
    pub command: String,
    /// When it was made.
    pub at: u64,
    /// For display: the countdown itself is on the monotonic clock.
    pub deadline: u64,
    pub patch: Patch,
    /// The nodes and groups that `keep` must find working.
    #[serde(default)]
    pub exits: Vec<String>,
    /// The kept change this one undoes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undoes: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u64,
    #[serde(default)]
    groups: Vec<Group>,
    #[serde(default)]
    devices: Vec<Device>,
    #[serde(default)]
    rules: Vec<String>,
    /// The change that waits to be kept. Written before it takes effect, so
    /// a daemon that starts and finds one takes it back first.
    #[serde(default)]
    change: Option<Change>,
    #[serde(default)]
    history: Vec<Change>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Outcome {
    Kept,
    Reverted,
}

/// The file's bytes; none when there is no file.
type Raw = Option<Vec<u8>>;

/// The daemon's view of the file.
#[derive(Default)]
pub(super) struct Ledger {
    path: PathBuf,
    /// The file as last read or written: other content was put there by hand.
    seen: Raw,
    pub change: Option<Change>,
    pub history: Vec<Change>,
    /// How the changes since the start ended.
    pub ended: Vec<(String, Outcome)>,
    /// Set when the start went on without the file, or a part of it: nothing
    /// is written then.
    pub fault: Option<Fault>,
    /// The change in that file whose mode and node were put back already.
    settled: Option<String>,
}

fn load(path: &Path) -> Result<(Raw, File), Fault> {
    let raw = match desktop::read(path, LIMIT) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((None, File::default())),
        Err(_) => return Err(Fault::unread("文件读不出来", format!("cannot read {FILE}"))),
    };
    // The parser's own words could quote the file.
    let file: File = serde_json::from_slice(&raw).map_err(|e| {
        let detail = format!("invalid {FILE} at line {}", e.line());
        Fault::unread(format!("第 {} 行读不懂", e.line()), detail)
    })?;
    if file.version != 1 {
        let detail = format!("unsupported {FILE} version");
        return Err(Fault::unread("版本不认识", detail));
    }
    Ok((Some(raw), file))
}

impl File {
    fn content(&mut self) -> Managed {
        Managed {
            groups: std::mem::take(&mut self.groups),
            devices: std::mem::take(&mut self.devices),
            rules: std::mem::take(&mut self.rules),
        }
    }
}

impl Ledger {
    /// The file beside `config`, and what it adds. A shadow instance starts
    /// from a copy of the content and keeps its own changes in `shadow`.
    pub fn open(config: &Path, shadow: Option<&Path>) -> (Self, Managed) {
        let path = config.with_file_name(FILE);
        let (seen, mut file, fault) = match load(&path) {
            Ok((seen, file)) => (seen, file, None),
            Err(fault) => (None, File::default(), Some(fault)),
        };
        let content = file.content();
        let ledger = match shadow {
            Some(dir) => Self {
                path: dir.join(FILE),
                fault,
                ..Self::default()
            },
            None => Self {
                path,
                seen,
                change: file.change,
                history: file.history,
                fault,
                ..Self::default()
            },
        };
        (ledger, content)
    }

    /// Notes, and says in the log, what a start could not use.
    pub fn start_without(&mut self, fault: Option<Fault>) {
        self.fault = self.fault.take().or(fault);
        if let Some(fault) = &self.fault {
            eprintln!("rabbod: {fault}; repair or delete it, then reload");
        }
    }

    /// Goes on from `old`, which ran without this file.
    pub fn resume(&mut self, old: &Self) {
        self.ended = old.ended.clone();
        // Whoever changed the mode or the node since then meant it.
        if let Some(change) = self.change.as_mut() {
            if old.settled.as_ref() == Some(&change.id) {
                change.patch.mode = None;
                change.patch.choice = None;
            }
        }
    }

    /// The change that waited is out of effect, but not out of the file.
    pub fn set_aside(&mut self) {
        self.settled = self.change.take().map(|c| c.id);
    }

    /// The content someone else put in the file since, for a reload, and the
    /// bytes to `adopt` once it is in effect. The waiting change and the
    /// history are the daemon's own and not read again.
    pub fn edited(&self) -> Result<Option<(Managed, Raw)>, String> {
        let raw = match desktop::read(&self.path, LIMIT) {
            Ok(raw) => Some(raw),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(format!("cannot read {FILE}")),
        };
        if raw == self.seen {
            return Ok(None);
        }
        let (seen, mut file) = load(&self.path).map_err(|f| f.detail)?;
        Ok(Some((file.content(), seen)))
    }
    pub fn adopt(&mut self, seen: Raw) {
        self.seen = seen;
    }

    pub fn save(&mut self, content: &Managed) -> Result<(), String> {
        let oldest = now().saturating_sub(HISTORY_MS);
        self.history.retain(|c| c.at >= oldest);
        let extra = self.history.len().saturating_sub(HISTORY);
        self.history.drain(..extra);
        let file = File {
            version: 1,
            groups: content.groups.clone(),
            devices: content.devices.clone(),
            rules: content.rules.clone(),
            change: self.change.clone(),
            history: self.history.clone(),
        };
        let mut raw = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
        raw.push(b'\n');
        if self.seen.as_ref() == Some(&raw) {
            return Ok(());
        }
        desktop::write(&self.path, &raw).map_err(|_| format!("cannot write {FILE}"))?;
        self.seen = Some(raw);
        Ok(())
    }

    pub fn end(&mut self, id: &str, outcome: Outcome) {
        self.ended.push((id.to_owned(), outcome));
        let extra = self.ended.len().saturating_sub(64);
        self.ended.drain(..extra);
    }
    pub fn outcome(&self, id: &str) -> Option<Outcome> {
        let ended = self.ended.iter().rev().find(|(i, _)| i == id);
        ended
            .map(|(_, o)| *o)
            .or_else(|| self.kept(id).map(|_| Outcome::Kept))
    }
    pub fn kept(&self, id: &str) -> Option<&Change> {
        self.history.iter().find(|c| c.id == id)
    }
}
