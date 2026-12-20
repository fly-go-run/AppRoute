// Aho-Corasick returns matches by position. AppRoute needs the first *rule*,
// including duplicates and overlapping patterns, possibly resuming midway.
use aho_corasick::AhoCorasick;
use std::{ptr, slice};

pub(crate) struct Keywords(AhoCorasick);
// The C header's name (include/approute_rust.h).
type ArKeywords = Keywords;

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

// Input buffers are borrowed only for the call. A compact length-prefixed
// encoding accepts any Go string, including embedded NUL and invalid UTF-8.
#[no_mangle]
unsafe extern "C" fn ar_keywords_new(data: *const u8, size: usize) -> *mut ArKeywords {
    crate::ffi_result(ptr::null_mut(), || {
        if data.is_null() || size > isize::MAX as usize {
            return ptr::null_mut();
        }
        let mut buf = slice::from_raw_parts(data, size);
        let mut patterns = Vec::new();
        while !buf.is_empty() {
            let Some((header, rest)) = buf.split_first_chunk::<4>() else {
                return ptr::null_mut();
            };
            let Some((word, tail)) = rest.split_at_checked(u32::from_le_bytes(*header) as usize)
            else {
                return ptr::null_mut();
            };
            patterns.push(word);
            buf = tail;
        }
        Keywords::new(&patterns).map_or(ptr::null_mut(), |k| Box::into_raw(Box::new(k)))
    })
}

#[no_mangle]
unsafe extern "C" fn ar_keywords_next(
    index: *const ArKeywords,
    host: *const u8,
    size: usize,
    from: usize,
) -> isize {
    crate::ffi_result(-1, || {
        let Some(index) = index.as_ref() else {
            return -1;
        };
        if host.is_null() || size > isize::MAX as usize {
            return -1;
        }
        index
            .next(slice::from_raw_parts(host, size), from)
            .map_or(-1, |i| i as isize)
    })
}

#[no_mangle]
unsafe extern "C" fn ar_keywords_free(index: *mut ArKeywords) {
    crate::ffi_result((), || {
        if !index.is_null() {
            drop(Box::from_raw(index))
        }
    })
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

#[test]
fn missing_index_returns_no_match() {
    assert_eq!(
        unsafe { ar_keywords_next(ptr::null(), b"a".as_ptr(), 1, 0) },
        -1
    );
}
