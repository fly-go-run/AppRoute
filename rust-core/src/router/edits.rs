//! Turns a write command of `rabbod ctl` into new settings (AG1 step 3).
//! Nothing here takes effect. What config.yaml says is never changed by a
//! command: editing one of its items is refused with its place.
use super::{
    agent::{clean, Devices, Failure, Names},
    config::Config,
    managed::{is_rule, Device, Group},
    patch::{Choice, Settings},
};
use crate::policy::Policy;
use serde_json::Value;
use std::net::IpAddr;

pub(super) const DIRECT: &str = "DIRECT";
pub(super) const REJECT: &str = "REJECT";

/// The commands that change something, with names as they were typed.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Write {
    Use {
        group: String,
        member: String,
    },
    Mode(String),
    AddRule {
        rule: String,
        at: usize,
    },
    RemoveRule(String),
    MoveRule {
        rule: String,
        at: usize,
    },
    AddGroup {
        name: String,
        kind: String,
        members: Vec<String>,
    },
    EditGroup {
        name: String,
        kind: Option<String>,
        add: Vec<String>,
        drop: Vec<String>,
    },
    RemoveGroup(String),
    SetDevice {
        device: String,
        policy: String,
        target: Option<String>,
        strict: Option<bool>,
    },
    Undo(String),
}

impl Write {
    pub fn command(&self) -> &'static str {
        match self {
            Self::Use { .. } => "use",
            Self::Mode(_) => "mode",
            Self::AddRule { .. } => "rule add",
            Self::RemoveRule(_) => "rule remove",
            Self::MoveRule { .. } => "rule move",
            Self::AddGroup { .. } => "group add",
            Self::EditGroup { .. } => "group edit",
            Self::RemoveGroup(_) => "group remove",
            Self::SetDevice { .. } => "device set",
            Self::Undo(_) => "undo",
        }
    }
}

fn invalid(message: &str) -> Failure {
    Failure::new("invalid_rule", message, "没有任何改动")
}
fn missing(message: &str, command: &str) -> Failure {
    let hint = format!("运行 rabbod ctl {command} 查看");
    Failure::new("not_found", message, &hint)
}
pub(super) fn handwritten(message: &str) -> Failure {
    Failure::new(
        "conflict",
        message,
        "它写在 config.yaml 里，命令不修改这个文件；请用户自己改",
    )
}

/// The settings in effect and the names an edit is written with.
pub(super) struct Edits<'a> {
    pub cfg: &'a Config,
    pub policy: &'a Policy,
    pub names: &'a Names,
    pub devices: &'a Devices,
}

impl Edits<'_> {
    pub fn settings(&self) -> Settings {
        Settings {
            managed: self.cfg.managed.clone(),
            mode: self.cfg.mode.clone(),
            choice: None,
        }
    }

    pub fn apply(&self, write: &Write) -> Result<Settings, Failure> {
        let mut next = self.settings();
        let rules = &mut next.managed.rules;
        match write {
            Write::Use { group, member } => next.choice = Some(self.choose(group, member)?),
            Write::Mode(mode) => next.mode = mode.clone(),
            Write::AddRule { rule, at } => {
                let line = self.rule(rule)?;
                if find(rules, &line).is_none() {
                    rules.insert((at - 1).min(rules.len()), line);
                }
            }
            Write::RemoveRule(rule) => {
                rules.remove(self.line(rules, rule)?);
            }
            Write::MoveRule { rule, at } => {
                let line = rules.remove(self.line(rules, rule)?);
                rules.insert((at - 1).min(rules.len()), line);
            }
            Write::AddGroup {
                name,
                kind,
                members,
            } => {
                let members = self.targets(members)?;
                if !crate::policy::valid_name(name)
                    || clean(name) != *name
                    || name.ends_with(" · 可回退")
                {
                    return Err(invalid("这个名称不能用于策略组"));
                }
                let builtin = [DIRECT, REJECT, "REJECT-DROP", "PASS"];
                if builtin.iter().any(|b| b.eq_ignore_ascii_case(name))
                    || self.policy.groups.contains_key(name)
                    || self.policy.nodes.contains_key(name)
                {
                    return Err(invalid("名称已被使用"));
                }
                next.managed.groups.push(Group {
                    name: name.clone(),
                    kind: kind.clone(),
                    members,
                });
            }
            Write::EditGroup {
                name,
                kind,
                add,
                drop,
            } => {
                let place = self.group(name)?;
                let (add, drop) = (self.targets(add)?, self.targets(drop)?);
                let group = &mut next.managed.groups[place];
                if drop.iter().any(|m| !group.members.contains(m)) {
                    return Err(missing("这个组没有要移除的成员", "groups"));
                }
                group.members.retain(|m| !drop.contains(m));
                for member in add {
                    if !group.members.contains(&member) {
                        group.members.push(member);
                    }
                }
                if group.members.is_empty() {
                    return Err(invalid("策略组至少要有一个成员"));
                }
                if let Some(kind) = kind {
                    group.kind = kind.clone();
                }
            }
            Write::RemoveGroup(name) => {
                let group = next.managed.groups.remove(self.group(name)?);
                self.unused(&group.name, &next)?;
            }
            Write::SetDevice {
                device,
                policy,
                target,
                strict,
            } => {
                let address = self.devices.find(device)?;
                if address.is_unspecified() || address.is_multicast() || address.is_loopback() {
                    return Err(invalid("这不是局域网设备的地址"));
                }
                if self.cfg.covering(address).is_some() {
                    return Err(handwritten("这个设备的策略是用户手写的"));
                }
                let target = target.as_deref().map(|t| self.target(t)).transpose()?;
                set(&mut next.managed.devices, address, policy, target, *strict)?;
            }
            // `Gateway::undoing`: it needs what was kept.
            Write::Undo(_) => unreachable!("undone from the history"),
        }
        Ok(next)
    }

    /// What traffic can be sent to, as rules write it.
    fn target(&self, query: &str) -> Result<String, Failure> {
        for builtin in [DIRECT, REJECT] {
            if builtin.eq_ignore_ascii_case(query) {
                return Ok(builtin.into());
            }
        }
        let name = self.names.find(query)?.0;
        if name.contains(',') {
            return Err(invalid("目标名称无法用于规则"));
        }
        Ok(name.to_owned())
    }
    fn targets(&self, queries: &[String]) -> Result<Vec<String>, Failure> {
        let mut out = Vec::new();
        for query in queries {
            let name = self.target(query)?;
            if !out.contains(&name) {
                out.push(name);
            }
        }
        Ok(out)
    }

    fn choose(&self, group: &str, member: &str) -> Result<Choice, Failure> {
        let (name, is_group) = self.names.find(group)?;
        let Some(group) = self.policy.groups.get(name).filter(|_| is_group) else {
            return Err(missing("这是节点，不是策略组", "groups"));
        };
        if group.automatic() {
            return Err(Failure::new(
                "invalid_rule",
                "这个组自动选择，不能手动选",
                "rabbod ctl groups 里 type 是 select 的才能选",
            ));
        }
        let after = self.target(member)?;
        if self.policy.empty_groups.contains(name) || group.check_selection(&after).is_err() {
            return Err(missing("这个组里没有它", "groups"));
        }
        Ok(Choice {
            group: name.to_owned(),
            before: group.selected_name().to_owned(),
            after,
        })
    }

    /// The place of a group that `group add` made.
    fn group(&self, query: &str) -> Result<usize, Failure> {
        let (name, is_group) = self.names.find(query)?;
        if !is_group {
            return Err(missing("这是节点，不是策略组", "groups"));
        }
        let own = &self.cfg.managed.groups;
        if let Some(place) = own.iter().position(|g| g.name == name) {
            return Ok(place);
        }
        let written = self.cfg.written_profile().unwrap_or_default();
        let mut written = written["groups"].as_array().into_iter().flatten();
        Err(if written.any(|g| g["name"] == name) {
            handwritten("这个策略组是用户手写的")
        } else {
            invalid("内置的策略组不能修改")
        })
    }
    fn unused(&self, name: &str, next: &Settings) -> Result<(), Failure> {
        let own = &next.managed;
        let written = self.cfg.written_profile().unwrap_or_default();
        let written = written["groups"].as_array().into_iter().flatten();
        let mut members = written.flat_map(|g| g["members"].as_array().into_iter().flatten());
        let used = if members.any(|m| m == name)
            || own
                .groups
                .iter()
                .any(|g| g.members.iter().any(|m| m == name))
        {
            "其他策略组"
        } else if own.devices.iter().any(|d| d.policy == name)
            || self.cfg.devices.iter().any(|e| e.policy.trim() == name)
        {
            "设备策略"
        } else if own
            .rules
            .iter()
            .chain(&self.cfg.custom)
            .any(|r| sends(r) == Some(name))
            || self.cfg.strict_destinations.target.trim() == name
        {
            "规则"
        } else {
            return Ok(());
        };
        Err(invalid(&format!("{used}还在用这个策略组")))
    }

    /// The line with its target as the core writes it, or why it cannot be
    /// used. The compiler checks the rest.
    fn rule(&self, typed: &str) -> Result<String, Failure> {
        let typed = typed.trim();
        if typed.contains(['\n', '\r']) || typed.starts_with('#') {
            return Err(invalid("一次只能加一条规则"));
        }
        let kind = typed.split(',').next().unwrap_or_default();
        if kind.trim().eq_ignore_ascii_case("MATCH") {
            return Err(Failure::new(
                "invalid_rule",
                "MATCH 会盖住后面所有的规则，不能加",
                "切换模式用 rabbod ctl mode",
            ));
        }
        let written = sends(typed).filter(|t| !t.is_empty() && is_rule(typed));
        let written = written.ok_or_else(bad_rule)?;
        let found = self.target(written)?;
        let start = written.as_ptr() as usize - typed.as_ptr() as usize;
        Ok(format!(
            "{}{found}{}",
            &typed[..start],
            &typed[start + written.len()..]
        ))
    }

    /// The place of a rule `rule add` made.
    fn line(&self, rules: &[String], query: &str) -> Result<usize, Failure> {
        if let Some(place) = find(rules, query) {
            return Ok(place);
        }
        Err(if find(&self.cfg.custom, query).is_some() {
            handwritten("这条规则是用户手写的")
        } else {
            missing("没有这条自定义规则", "rules")
        })
    }
}

pub(super) fn bad_rule() -> Failure {
    Failure::new(
        "invalid_rule",
        "规则格式无效",
        "例如 DOMAIN-SUFFIX,example.com,节点选择",
    )
}

fn set(
    devices: &mut Vec<Device>,
    address: IpAddr,
    policy: &str,
    target: Option<String>,
    strict: Option<bool>,
) -> Result<(), Failure> {
    let place = devices.iter().position(|d| d.address == address);
    let old = place.map(|i| &devices[i]);
    let proxied = old.filter(|d| !matches!(d.policy.as_str(), DIRECT | REJECT));
    let policy = match policy {
        "follow" => {
            if let Some(i) = place {
                devices.remove(i);
            }
            return Ok(());
        }
        "direct" => DIRECT.to_owned(),
        "block" => REJECT.to_owned(),
        // Without a target a device stays on the one it has.
        _ => target
            .or_else(|| proxied.map(|d| d.policy.clone()))
            .unwrap_or_else(|| crate::defaults::SELECT.into()),
    };
    let next = Device {
        address,
        strict: strict.unwrap_or_else(|| proxied.is_some_and(|d| d.strict))
            && !matches!(policy.as_str(), DIRECT | REJECT),
        policy,
    };
    match place {
        Some(i) => devices[i] = next,
        None => devices.push(next),
    }
    Ok(())
}

/// Where a rule sends what it matches, as `rules::Condition::line` reads it.
pub(super) fn sends(line: &str) -> Option<&str> {
    let (kind, rest) = line.split_once(',')?;
    let kind = kind.trim().to_ascii_uppercase();
    Some(match kind.as_str() {
        "MATCH" => rest.trim(),
        "AND" | "OR" | "NOT" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            rest.rsplit_once(',')?.1.trim()
        }
        _ => rest.split(',').nth(1)?.trim(),
    })
}

/// The line that reads as `query` does in `rabbod ctl rules`, with or
/// without its target.
fn find(rules: &[String], query: &str) -> Option<usize> {
    let plain = |text: &str| {
        let text = clean(text);
        let fields: Vec<_> = text.split(',').map(str::trim).collect();
        fields.join(",").to_lowercase()
    };
    let wanted = plain(query);
    let short = |rule: &str| {
        let text = plain(rule);
        let fields: Vec<_> = text.split(',').take(2).collect();
        fields.join(",")
    };
    let whole = rules.iter().position(|r| plain(r) == wanted);
    whole.or_else(|| rules.iter().position(|r| short(r) == wanted))
}

/// `follow`, `direct`, `block` or `proxy`, as the answers say it.
pub(super) fn word(policy: &str) -> &'static str {
    match policy {
        DIRECT => "direct",
        REJECT => "block",
        "" => "follow",
        _ => "proxy",
    }
}

/// A list of changes, for the answer: kind, name, before and after.
pub(super) fn changes(patch: &super::patch::Patch, names: &Names, devices: &Devices) -> Value {
    use serde_json::json;
    let mut items = Vec::new();
    if let Some(c) = &patch.choice {
        items.push(json!({"kind":"choice","name":names.label(&c.group),
            "from":names.label(&c.before),"to":names.label(&c.after)}));
    }
    if let Some((from, to)) = &patch.mode {
        items.push(json!({"kind":"mode","from":from,"to":to}));
    }
    if let Some((old, new)) = &patch.rules {
        // A moved rule is one line out and the same line in.
        for hunk in super::patch::hunks(old, new) {
            for line in &old[hunk.range] {
                items.push(json!({"kind":"rule","from":clean(line),"to":null}));
            }
            for line in &hunk.lines {
                items.push(json!({"kind":"rule","from":null,"to":clean(line)}));
            }
        }
    }
    let device = |d: &Option<Device>| match d.as_ref() {
        None => json!({"policy":"follow"}),
        Some(d) => match word(&d.policy) {
            "proxy" => {
                json!({"policy":"proxy","target":names.label(&d.policy),"strict":d.strict})
            }
            word => json!({"policy":word}),
        },
    };
    for item in &patch.devices {
        let address = item.key();
        let name = devices.names.get(&address).unwrap_or(&address);
        items.push(json!({"kind":"device","name":name,"address":address,
            "from":device(&item.before),"to":device(&item.after)}));
    }
    let group = |g: &Option<Group>| {
        g.as_ref().map(|g| {
            let members: Vec<_> = g.members.iter().map(|m| names.label(m)).collect();
            json!({"type":g.kind,"members":members})
        })
    };
    for item in &patch.groups {
        items.push(json!({"kind":"group","name":clean(&item.key()),
            "from":group(&item.before),"to":group(&item.after)}));
    }
    super::agent::cut(items)
}
