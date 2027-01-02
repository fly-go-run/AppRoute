//! One change as what it was before and after, item by item, so it can be
//! taken out of a configuration somebody else edited since (AG1, 撤回). The
//! Mac's `AgentPatch` and `ThreeWay`, for what the router's commands change.
use super::managed::{Device, Group, Managed};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, hash::Hash, ops::Range};

pub(super) trait Keyed {
    fn key(&self) -> String;
}
impl Keyed for Group {
    fn key(&self) -> String {
        self.name.clone()
    }
}
impl Keyed for Device {
    fn key(&self) -> String {
        self.address.to_string()
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Item<T> {
    /// Its place before the change, where an undo puts it back.
    at: usize,
    pub before: Option<T>,
    pub after: Option<T>,
}
impl<T: Keyed> Item<T> {
    pub fn key(&self) -> String {
        let any = self.after.as_ref().or(self.before.as_ref());
        any.map(Keyed::key).unwrap_or_default()
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Choice {
    pub group: String,
    pub before: String,
    pub after: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Patch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<(String, String)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub choice: Option<Choice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<(Vec<String>, Vec<String>)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<Item<Device>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Item<Group>>,
}

/// What a command, or an undo, makes of the router's settings.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Settings {
    pub managed: Managed,
    pub mode: String,
    /// A group's member, with the one it is on.
    pub choice: Option<Choice>,
}

fn items<T: Keyed + Clone + PartialEq>(old: &[T], new: &[T]) -> Vec<Item<T>> {
    let find = |list: &[T], key: &str| list.iter().find(|t| t.key() == key).cloned();
    let mut out = Vec::new();
    for (at, t) in old.iter().enumerate() {
        let after = find(new, &t.key());
        if after.as_ref() != Some(t) {
            out.push(Item {
                at,
                before: Some(t.clone()),
                after,
            });
        }
    }
    for t in new.iter().filter(|t| find(old, &t.key()).is_none()) {
        out.push(Item {
            at: old.len(),
            before: None,
            after: Some(t.clone()),
        });
    }
    out
}

/// True when everything could be undone.
fn undo_items<T: Keyed + Clone + PartialEq>(items: &[Item<T>], current: &mut Vec<T>) -> bool {
    let mut clean = true;
    for item in items {
        let key = item.key();
        let place = current.iter().position(|t| t.key() == key);
        let now = place.map(|i| &current[i]);
        if now == item.before.as_ref() {
            continue;
        }
        if now != item.after.as_ref() {
            clean = false;
            continue;
        }
        match (place, &item.before) {
            (Some(i), Some(before)) => current[i] = before.clone(),
            (Some(i), None) => {
                current.remove(i);
            }
            (None, Some(before)) => current.insert(item.at.min(current.len()), before.clone()),
            (None, None) => {}
        }
    }
    clean
}

impl Patch {
    /// From `old` to `new`; the choice is `new`'s.
    pub fn between(old: &Settings, new: &Settings) -> Self {
        let moved = |a: &str, b: &str| (a != b).then(|| (a.to_owned(), b.to_owned()));
        let (was, is) = (&old.managed, &new.managed);
        Self {
            mode: moved(&old.mode, &new.mode),
            choice: new.choice.clone().filter(|c| c.before != c.after),
            rules: (was.rules != is.rules).then(|| (was.rules.clone(), is.rules.clone())),
            devices: items(&was.devices, &is.devices),
            groups: items(&was.groups, &is.groups),
        }
    }
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// `now` without this change, and what somebody changed since: that
    /// stays as it is. `chosen` answers the member a group is on. Running it
    /// again changes nothing, so an undo cut short is simply repeated.
    pub fn undo(
        &self,
        now: &Settings,
        chosen: impl Fn(&str) -> Option<String>,
    ) -> (Settings, Vec<&'static str>) {
        let mut next = Settings {
            choice: None,
            ..now.clone()
        };
        let mut conflicts = Vec::new();
        if let Some((before, after)) = &self.mode {
            if now.mode == *after {
                next.mode = before.clone();
            } else if now.mode != *before {
                conflicts.push("mode");
            }
        }
        if let Some((before, after)) = &self.rules {
            match undo_lines(before, after, &now.managed.rules) {
                Some(rules) => next.managed.rules = rules,
                None => conflicts.push("rules"),
            }
        }
        if !undo_items(&self.devices, &mut next.managed.devices) {
            conflicts.push("device");
        }
        if !undo_items(&self.groups, &mut next.managed.groups) {
            conflicts.push("group");
        }
        if let Some(choice) = &self.choice {
            let on = chosen(&choice.group);
            if on.as_ref() == Some(&choice.after) {
                next.choice = Some(Choice {
                    group: choice.group.clone(),
                    before: choice.after.clone(),
                    after: choice.before.clone(),
                });
            } else if on.as_ref() != Some(&choice.before) {
                conflicts.push("choice");
            }
        }
        (next, conflicts)
    }
}

/// The lines of the old list in `range` are `lines` in the new one.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Hunk {
    pub range: Range<usize>,
    pub lines: Vec<String>,
}
impl Hunk {
    /// Two insertions at one place both fit; lines both sides took out or
    /// replaced do not.
    fn collides(&self, other: &Self) -> bool {
        let (a, b) = (&self.range, &other.range);
        let inside = |p: usize, r: &Range<usize>| r.start < p && p < r.end;
        match (a.is_empty(), b.is_empty()) {
            (true, true) => false,
            (true, false) => inside(a.start, b),
            (false, true) => inside(b.start, a),
            (false, false) => a.start < b.end && b.start < a.end,
        }
    }
}

/// The places of a longest common subsequence, in both lists.
fn common<T: Eq + Hash>(a: &[T], b: &[T]) -> Vec<(usize, usize)> {
    // What both ends share needs no table: a change is a line or two.
    let head = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (x, y) = (&a[head..], &b[head..]);
    let tail = x.iter().rev().zip(y.iter().rev());
    let tail = tail.take_while(|(x, y)| x == y).count();
    let (x, y) = (&x[..x.len() - tail], &y[..y.len() - tail]);
    let mut out: Vec<_> = (0..head).map(|i| (i, i)).collect();
    let width = y.len() + 1;
    let mut table = vec![0u32; (x.len() + 1) * width];
    for i in (0..x.len()).rev() {
        for j in (0..y.len()).rev() {
            table[i * width + j] = if x[i] == y[j] {
                table[(i + 1) * width + j + 1] + 1
            } else {
                table[(i + 1) * width + j].max(table[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < x.len() && j < y.len() {
        if x[i] == y[j] {
            out.push((head + i, head + j));
            (i, j) = (i + 1, j + 1);
        } else if table[(i + 1) * width + j] >= table[i * width + j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out.extend((0..tail).map(|i| (a.len() - tail + i, b.len() - tail + i)));
    out
}

pub(super) fn hunks(from: &[String], to: &[String]) -> Vec<Hunk> {
    let mut out = Vec::new();
    let (mut old, mut new) = (0, 0);
    let end = (from.len(), to.len());
    for (i, j) in common(from, to).into_iter().chain([end]) {
        if old < i || new < j {
            out.push(Hunk {
                range: old..i,
                lines: to[new..j].to_vec(),
            });
        }
        (old, new) = (i + 1, j + 1);
    }
    out
}

/// None: somebody edited the same lines, and theirs stay.
fn undo_lines(before: &[String], after: &[String], current: &[String]) -> Option<Vec<String>> {
    if current == after {
        return Some(before.to_vec());
    }
    if current == before {
        return Some(current.to_vec());
    }
    let (ours, theirs) = (hunks(after, before), hunks(after, current));
    // Already taken out by hand, whatever else was edited around it.
    if ours.iter().all(|h| theirs.contains(h)) {
        return Some(current.to_vec());
    }
    if ours.iter().any(|h| theirs.iter().any(|t| h.collides(t))) {
        return None;
    }
    let mut all: Vec<&Hunk> = ours.iter().chain(&theirs).collect();
    all.sort_by_key(|h| h.range.start);
    let mut out = Vec::new();
    let mut place = 0;
    for hunk in all {
        out.extend_from_slice(&after[place..hunk.range.start.max(place)]);
        out.extend(hunk.lines.iter().cloned());
        place = place.max(hunk.range.end);
    }
    out.extend_from_slice(&after[place..]);
    Some(out)
}

/// The nodes and groups a set of lines newly sends traffic to.
pub(super) fn added(old: &[String], new: &[String]) -> Vec<String> {
    let old: HashSet<&String> = old.iter().collect();
    new.iter().filter(|l| !old.contains(l)).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.chars().map(String::from).collect()
    }
    fn undo(before: &str, after: &str, current: &str) -> Option<String> {
        undo_lines(&lines(before), &lines(after), &lines(current)).map(|v| v.concat())
    }

    #[test]
    fn a_line_is_taken_out_of_a_list_others_edited() {
        for (before, after, current, want) in [
            ("bc", "abc", "abc", Some("bc")),
            ("bc", "abc", "bc", Some("bc")),
            // Something else was added, removed or is already undone.
            ("bc", "abc", "abcd", Some("bcd")),
            ("bc", "abc", "xabc", Some("xbc")),
            ("bc", "abc", "ab", Some("b")),
            ("bc", "abc", "bcd", Some("bcd")),
            // A removal goes back where it was, a move back to its place.
            ("abc", "ac", "acd", Some("abcd")),
            ("abc", "bca", "bcad", Some("abcd")),
            // The same line was edited, or its neighbours with it.
            ("abc", "axc", "ayc", None),
            ("abc", "ac", "d", None),
        ] {
            assert_eq!(
                undo(before, after, current).as_deref(),
                want,
                "{before} {after} {current}"
            );
        }
    }
}
