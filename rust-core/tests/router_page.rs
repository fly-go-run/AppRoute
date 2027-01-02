//! The router's page in English (docs/specs/EN1-english-interface.md). Only
//! its text is read, so this runs on every host, not just on Linux.
use std::collections::{BTreeMap, BTreeSet};

const UI: &str = include_str!("../src/router/ui/index.html");

fn han(text: &str) -> bool {
    text.chars().any(|c| ('\u{3001}'..='\u{9fff}').contains(&c))
}

/// `text` without what lies between `open` and `close`, and those parts.
fn cut<'a>(text: &'a str, open: &str, close: &str) -> (String, Vec<&'a str>) {
    let (mut rest, mut kept, mut parts) = (text, String::new(), Vec::new());
    while let Some(at) = rest.find(open) {
        let from = at + open.len();
        let Some(len) = rest[from..].find(close) else {
            break;
        };
        kept.push_str(&rest[..at]);
        parts.push(&rest[from..from + len]);
        rest = &rest[from + len + close.len()..];
    }
    (kept + rest, parts)
}

fn slots(text: &str) -> BTreeSet<&str> {
    cut(text, "{", "}").1.into_iter().collect()
}

/// EN1: every Chinese text of the page has an English entry with the same
/// values, and none is shown past the table.
#[test]
fn every_text_of_the_page_has_its_english() {
    let (html, script) = UI.split_once("<script>").unwrap();
    let (before, table) = script.split_once("const EN = {").unwrap();
    let (table, code) = table.split_once("\n  };\n").unwrap();

    let mut sections: BTreeMap<&str, BTreeMap<&str, Vec<&str>>> = BTreeMap::new();
    for section in table.split("\n    },") {
        let Some((name, rows)) = section.split_once(": {\n") else {
            continue;
        };
        let entries = sections.entry(name.trim()).or_default();
        // Odd pieces are the quoted texts; a key has a colon behind it.
        let pieces: Vec<_> = rows.split('\'').collect();
        let mut key = "";
        for pair in pieces[1..].chunks(2) {
            let [text, behind] = pair else { continue };
            if behind.trim_start().starts_with(':') {
                key = text;
                assert!(entries.insert(key, Vec::new()).is_none(), "twice: {key}");
            } else {
                entries.get_mut(key).unwrap().push(text);
            }
        }
    }
    assert_eq!(
        sections.keys().copied().collect::<Vec<_>>(),
        ["daemon", "groups", "ui"]
    );
    for (key, english) in sections.values().flatten() {
        assert!(!english.is_empty(), "no English: {key}");
        for text in english {
            assert!(!han(text), "{key}: {text}");
            assert_eq!(slots(key), slots(text), "{key}: {text}");
        }
    }

    let ui = &sections["ui"];
    let (html, _) = cut(&cut(html, "<style>", "</style>").0, "<!--", "-->");
    for attribute in ["title=\"", "placeholder=\"", "aria-label=\""] {
        for text in cut(&html, attribute, "\"").1.iter().filter(|v| han(v)) {
            assert!(ui.contains_key(text), "not in the table: {text}");
        }
    }
    for text in html.split('>').filter_map(|v| v.split('<').next()) {
        assert!(
            !han(text) || ui.contains_key(text.trim()),
            "not in the table: {text}"
        );
    }

    let (rest, keys) = cut(code, "t('", "'");
    for key in keys.iter().filter(|v| han(v)) {
        assert!(ui.contains_key(key), "not in the table: {key}");
    }
    for line in before.lines().chain(rest.lines()) {
        let shown = line.split("// ").next().unwrap();
        assert!(
            !han(shown) || shown.contains("const SELECT = '节点选择'"),
            "shown untranslated: {line}"
        );
    }
    // What the daemon says in Chinese and the page shows.
    let monitor = include_str!("../src/router/monitor.rs");
    let monitor = monitor.split_once("#[cfg(test)]").unwrap().0;
    for line in monitor.lines().filter(|v| !v.trim().starts_with("//")) {
        for text in line.split('"').skip(1).step_by(2).filter(|v| han(v)) {
            assert!(sections["daemon"].contains_key(text), "no English: {text}");
        }
    }
}
