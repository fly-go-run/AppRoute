// Aho-Corasick returns matches by position. AppRoute needs the first *rule*,
// including duplicates and overlapping patterns, possibly resuming midway.
use aho_corasick::AhoCorasick;

pub(crate) struct Keywords(AhoCorasick);

impl Keywords {
    pub fn new<P: AsRef<[u8]>>(patterns: &[P]) -> Option<Self> {
        if patterns.is_empty() || patterns.iter().any(|p| p.as_ref().is_empty()) {
            return None;
        }
        AhoCorasick::new(patterns).ok().map(Self)
    }

    pub fn next(&self, host: &[u8], from: usize) -> Option<usize> {
        let mut best = None;
        for m in self.0.find_overlapping_iter(host) {
            let i = m.pattern().as_usize();
            if i == from {
                return Some(i);
            }
            if i > from && best.is_none_or(|b| i < b) {
                best = Some(i)
            }
        }
        best
    }
}

#[test]
fn rule_priority_and_resume() {
    let index = Keywords::new(&["xyz", "a", "ab", "a"]).unwrap();
    let h = b"ab.xyz";
    for i in 0..4 {
        assert_eq!(index.next(h, i), Some(i));
    }
    assert_eq!(index.next(h, 4), None);
    assert_eq!(index.next(b"AB", 0), None);
}
