//! The time zone that draws the day boundary of today's traffic (PL2-M2).
//! A host reports its zone as an IANA name, a UTC offset in seconds, or
//! both; the router reads the system's (`TZ`, OpenWrt's `/etc/TZ`, the
//! footer of `/etc/localtime`), as it did before (PL2 D4). A name is
//! resolved through the system's zoneinfo files to the POSIX rule at their
//! end, so summer time follows the rule; where no zoneinfo file exists
//! (Android) the host's offset is used as given.
use chrono::{DateTime, Datelike, NaiveDate};
use serde_json::Value;
use std::fs;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    /// Standard time, seconds east of UTC.
    std: i32,
    dst: Option<Dst>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Dst {
    offset: i32,
    start: Rule,
    end: Rule,
}

/// A POSIX transition: a date and a local time (seconds, may be negative
/// or past 24 h in TZif v3 footers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rule {
    date: RuleDate,
    time: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleDate {
    /// `Jn`: day 1–365, February 29 never counted.
    Julian(u16),
    /// `n`: day 0–365, February 29 counted.
    Day(u16),
    /// `Mm.w.d`: weekday d (0 Sunday) of week w (5: the last) of month m.
    Month(u8, u8, u8),
}

const ZONEINFO: [&str; 3] = [
    "/usr/share/zoneinfo",
    "/var/db/timezone/zoneinfo",
    "/usr/share/lib/zoneinfo",
];

impl Zone {
    /// Where nothing says otherwise: the router's fallback since RR1, the
    /// owner's own zone (北京时间).
    pub const FALLBACK: Zone = Zone {
        std: 8 * 3600,
        dst: None,
    };

    /// A fixed offset in seconds east of UTC, less than a day either way.
    pub fn fixed(seconds: i64) -> Option<Self> {
        (seconds.abs() < 86400).then_some(Self {
            std: seconds as i32,
            dst: None,
        })
    }

    /// Seconds east of UTC at the instant `utc` (seconds since 1970).
    pub fn offset_at(&self, utc: i64) -> i32 {
        let Some(d) = &self.dst else {
            return self.std;
        };
        let Some(year) = DateTime::from_timestamp(utc + i64::from(self.std), 0).map(|t| t.year())
        else {
            return self.std;
        };
        let start = d.start.local(year) - i64::from(self.std);
        let end = d.end.local(year) - i64::from(d.offset);
        let summer = if start < end {
            (start..end).contains(&utc)
        } else {
            !(end..start).contains(&utc)
        };
        if summer {
            d.offset
        } else {
            self.std
        }
    }

    /// The local day (days since 1970-01-01) at `utc_ms`.
    pub fn day(&self, utc_ms: u64) -> i64 {
        let secs = (utc_ms / 1000) as i64;
        (secs + i64::from(self.offset_at(secs))).div_euclid(86400)
    }

    /// The UTC instant (ms) at which local `day` begins, judged by the
    /// offset in effect around `near_ms`.
    pub(crate) fn midnight(&self, day: i64, near_ms: u64) -> u64 {
        let offset = i64::from(self.offset_at((near_ms / 1000) as i64));
        ((day * 86400 - offset).max(0) as u64) * 1000
    }

    /// A POSIX TZ string such as `CST-8`, `<+08>-8`, `UTC0` or
    /// `EST5EDT,M3.2.0,M11.1.0`. A summer-time part that does not parse is
    /// ignored, leaving the standard offset.
    pub fn posix(tz: &str) -> Option<Self> {
        let tz = tz.trim();
        if matches!(tz, "UTC" | "GMT" | "UCT" | "Zulu") {
            return Some(Self { std: 0, dst: None });
        }
        let (std, rest) = offset(name(tz)?)?;
        Some(Self {
            std,
            dst: (!rest.is_empty()).then(|| dst(rest, std)).flatten(),
        })
    }

    /// An IANA name (`Asia/Shanghai`) through the system's zoneinfo files.
    pub fn named(name: &str) -> Option<Self> {
        let name = name.trim();
        let safe = !name.is_empty()
            && name.len() <= 64
            && name.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-'))
            });
        if !safe {
            return None;
        }
        ZONEINFO.iter().find_map(|dir| {
            let bytes = small_file(&format!("{dir}/{name}"))?;
            Self::posix(tzif_footer(&bytes)?)
        })
    }

    /// The system's zone: `TZ`, then OpenWrt's `/etc/TZ` (from uci
    /// system.timezone), then the footer of `/etc/localtime`.
    pub fn system() -> Option<Self> {
        std::env::var("TZ")
            .ok()
            .and_then(|tz| {
                let tz = tz.trim();
                tz.strip_prefix(':')
                    .and_then(Self::named)
                    .or_else(|| Self::posix(tz))
                    .or_else(|| Self::named(tz))
            })
            .or_else(|| Self::posix(&String::from_utf8(small_file("/etc/TZ")?).ok()?))
            .or_else(|| Self::posix(tzif_footer(&small_file("/etc/localtime")?)?))
    }

    /// What a host reports, in its start configuration or a `network`
    /// request: an IANA name (or a POSIX TZ string), an offset in seconds
    /// east of UTC, or `{"name": ..., "offset": ...}`. With both, the name
    /// gives the summer-time rule unless it disagrees with the offset the
    /// host sees at `now` (a stale zoneinfo file): the host's clock wins.
    /// `Ok(None)`: nothing usable, keep the current zone. `Err`: malformed.
    pub fn from_host(value: &Value, now: i64) -> Result<Option<Self>, String> {
        const INVALID: &str = "invalid timeZone";
        let resolve = |name: &str| Self::named(name).or_else(|| Self::posix(name));
        let fixed = |v: &Value| v.as_i64().and_then(Self::fixed).ok_or(INVALID);
        match value {
            Value::Number(_) => fixed(value).map(Some).map_err(Into::into),
            Value::String(name) => Ok(resolve(name)),
            Value::Object(o) => {
                if o.keys().any(|k| k != "name" && k != "offset") {
                    return Err(INVALID.into());
                }
                let offset = o.get("offset").map(fixed).transpose()?;
                let named = match o.get("name") {
                    None => None,
                    Some(v) => resolve(v.as_str().ok_or(INVALID)?),
                };
                Ok(match (named, offset) {
                    (Some(z), Some(f)) if z.offset_at(now) != f.std => Some(f),
                    (Some(z), _) => Some(z),
                    (None, f) => f,
                })
            }
            _ => Err(INVALID.into()),
        }
    }
}

fn small_file(path: &str) -> Option<Vec<u8>> {
    fs::metadata(path)
        .ok()
        .filter(|m| m.is_file() && m.len() <= 1 << 20)
        .and_then(|_| fs::read(path).ok())
}

/// The POSIX string at the end of a version 2+ TZif file.
pub(crate) fn tzif_footer(bytes: &[u8]) -> Option<&str> {
    if !bytes.starts_with(b"TZif") || bytes.get(4).is_none_or(|v| *v < b'2') {
        return None;
    }
    let text = bytes.strip_suffix(b"\n")?;
    let start = text.iter().rposition(|&b| b == b'\n')? + 1;
    std::str::from_utf8(&text[start..]).ok()
}

/// A zone abbreviation: `<...>` or at least three letters. Returns the rest.
fn name(s: &str) -> Option<&str> {
    if let Some(quoted) = s.strip_prefix('<') {
        let end = quoted.find('>').filter(|&n| n >= 3)?;
        return Some(&quoted[end + 1..]);
    }
    let n = s
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(s.len());
    (n >= 3).then(|| &s[n..])
}

/// `hh[:mm[:ss]]` as seconds, hours at most `max`.
fn hms(s: &str, max: i32) -> Option<(i32, &str)> {
    let end = s
        .find(|c: char| !c.is_ascii_digit() && c != ':')
        .unwrap_or(s.len());
    let mut seconds = 0;
    for (i, part) in s[..end].split(':').enumerate() {
        let limit = if i == 0 { max } else { 59 };
        if i > 2 || part.is_empty() || part.len() > if i == 0 { 3 } else { 2 } {
            return None;
        }
        let v: i32 = part.parse().ok().filter(|v| *v <= limit)?;
        seconds += v * [3600, 60, 1][i];
    }
    Some((seconds, &s[end..]))
}

/// A POSIX offset, west of UTC (`CST-8` is UTC+8), as seconds east.
fn offset(s: &str) -> Option<(i32, &str)> {
    let (west, rest) = match s.strip_prefix('-') {
        Some(r) => (false, r),
        None => (true, s.strip_prefix('+').unwrap_or(s)),
    };
    let (v, rest) = hms(rest, 24)?;
    Some((if west { -v } else { v }, rest))
}

fn dst(s: &str, std: i32) -> Option<Dst> {
    let rest = name(s)?;
    let (offset, rest) = if rest.is_empty() || rest.starts_with(',') {
        (std + 3600, rest)
    } else {
        offset(rest)?
    };
    let (start, end) = if rest.is_empty() {
        // No rule: the US rule, as tzcode assumes.
        let us = |m, w| Rule {
            date: RuleDate::Month(m, w, 0),
            time: 7200,
        };
        (us(3, 2), us(11, 1))
    } else {
        let (start, rest) = rule(rest.strip_prefix(',')?)?;
        let (end, rest) = rule(rest.strip_prefix(',')?)?;
        if !rest.is_empty() {
            return None;
        }
        (start, end)
    };
    Some(Dst { offset, start, end })
}

fn number(s: &str) -> Option<(u16, &str)> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    Some((s[..end].parse().ok()?, &s[end..]))
}

fn rule(s: &str) -> Option<(Rule, &str)> {
    let (date, rest) = if let Some(r) = s.strip_prefix('J') {
        let (n, r) = number(r)?;
        ((1..=365).contains(&n).then_some(RuleDate::Julian(n))?, r)
    } else if let Some(r) = s.strip_prefix('M') {
        let (m, r) = number(r)?;
        let (w, r) = number(r.strip_prefix('.')?)?;
        let (d, r) = number(r.strip_prefix('.')?)?;
        if !(1..=12).contains(&m) || !(1..=5).contains(&w) || d > 6 {
            return None;
        }
        (RuleDate::Month(m as u8, w as u8, d as u8), r)
    } else {
        let (n, r) = number(s)?;
        ((n <= 365).then_some(RuleDate::Day(n))?, r)
    };
    let (time, rest) = match rest.strip_prefix('/') {
        None => (7200, rest),
        Some(r) => {
            let (negative, r) = match r.strip_prefix('-') {
                Some(r) => (true, r),
                None => (false, r.strip_prefix('+').unwrap_or(r)),
            };
            let (v, r) = hms(r, 167)?;
            (if negative { -v } else { v }, r)
        }
    };
    Some((Rule { date, time }, rest))
}

impl Rule {
    /// Local seconds since 1970 of this transition in `year`.
    fn local(&self, year: i32) -> i64 {
        let jan1 = NaiveDate::from_ymd_opt(year, 1, 1).unwrap_or_default();
        let leap = NaiveDate::from_ymd_opt(year, 2, 29).is_some();
        let date = match self.date {
            RuleDate::Julian(n) => {
                let n = i64::from(n) - 1 + i64::from(leap && n >= 60);
                jan1 + chrono::Duration::days(n)
            }
            RuleDate::Day(n) => jan1 + chrono::Duration::days(i64::from(n)),
            RuleDate::Month(m, w, d) => {
                let first = NaiveDate::from_ymd_opt(year, u32::from(m), 1).unwrap_or(jan1);
                let weekday = first.weekday().num_days_from_sunday() as i64;
                let mut day = (i64::from(d) - weekday).rem_euclid(7) + 7 * (i64::from(w) - 1);
                let next = if m == 12 {
                    NaiveDate::from_ymd_opt(year + 1, 1, 1)
                } else {
                    NaiveDate::from_ymd_opt(year, u32::from(m) + 1, 1)
                };
                let length = next.map_or(28, |n| (n - first).num_days());
                while day >= length {
                    day -= 7;
                }
                first + chrono::Duration::days(day)
            }
        };
        date.and_hms_opt(0, 0, 0)
            .unwrap_or_default()
            .and_utc()
            .timestamp()
            + i64::from(self.time)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn std_offset(tz: &str) -> Option<i32> {
        Zone::posix(tz).map(|z| z.std)
    }

    #[test]
    fn posix_time_zones_give_their_standard_offsets() {
        for (tz, offset) in [
            ("CST-8", Some(8 * 3600)),
            ("CST-8\n", Some(8 * 3600)),
            ("<+08>-8", Some(8 * 3600)),
            ("UTC0", Some(0)),
            ("UTC", Some(0)),
            ("EST5EDT,M3.2.0,M11.1.0", Some(-5 * 3600)),
            ("<-03>3", Some(-3 * 3600)),
            ("IST-5:30", Some(5 * 3600 + 1800)),
            ("<+0545>-5:45", Some(5 * 3600 + 45 * 60)),
            ("Asia/Shanghai", None),
            (":Asia/Shanghai", None),
            ("", None),
            ("CST", None),
            ("XX-8", None),
            ("CST-25", None),
            ("CST-8:60", None),
        ] {
            assert_eq!(std_offset(tz), offset, "{tz}");
        }
        assert_eq!(tzif_footer(b"TZif2\0\0data\nCST-8\n"), Some("CST-8"));
        assert_eq!(tzif_footer(b"TZif\0\0\0data\nCST-8\n"), None);
        assert_eq!(tzif_footer(b"TZif2\0\0data"), None);
    }

    // 2026-07-01 12:00 and 2026-12-17 12:00 UTC.
    const JULY: i64 = 1_782_907_200;
    const DECEMBER: i64 = 1_797_508_800;

    #[test]
    fn summer_time_follows_the_rule() {
        let ny = Zone::posix("EST5EDT,M3.2.0,M11.1.0").unwrap();
        assert_eq!(ny.offset_at(JULY), -4 * 3600);
        assert_eq!(ny.offset_at(DECEMBER), -5 * 3600);
        // No rule: the US one.
        assert_eq!(Zone::posix("EST5EDT").unwrap(), ny);
        // 2026-03-08 02:00 EST (07:00 UTC) starts EDT; 2026-11-01 02:00 EDT
        // (06:00 UTC) ends it.
        let start = 1_772_953_200;
        assert_eq!(ny.offset_at(start - 1), -5 * 3600);
        assert_eq!(ny.offset_at(start), -4 * 3600);
        let end = 1_793_512_800;
        assert_eq!(ny.offset_at(end - 1), -4 * 3600);
        assert_eq!(ny.offset_at(end), -5 * 3600);
        // Southern hemisphere: summer spans the new year.
        let sydney = Zone::posix("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();
        assert_eq!(sydney.offset_at(JULY), 10 * 3600);
        assert_eq!(sydney.offset_at(DECEMBER), 11 * 3600);
        // Julian days and a negative transition time (TZif v3).
        let j = Zone::posix("<-02>2<-01>,J60/-1,300").unwrap();
        assert_eq!(j.offset_at(JULY), -3600);
        assert_eq!(j.offset_at(DECEMBER), -2 * 3600);
        // A broken rule leaves the standard offset.
        assert_eq!(Zone::posix("EST5EDT,M13.2.0,M11.1.0").unwrap().dst, None);
    }

    #[test]
    fn hosts_report_names_offsets_or_both() {
        let at = |v: Value| {
            Zone::from_host(&v, DECEMBER)
                .unwrap()
                .map(|z| z.offset_at(DECEMBER))
        };
        assert_eq!(at(json!(28800)), Some(28800));
        assert_eq!(at(json!(-3600)), Some(-3600));
        assert_eq!(at(json!("CST-8")), Some(28800));
        assert_eq!(at(json!({"offset": 19800})), Some(19800));
        assert_eq!(at(json!("No/Such_Zone")), None);
        assert_eq!(
            at(json!({"name": "No/Such_Zone", "offset": 3600})),
            Some(3600)
        );
        for bad in [
            json!(86400),
            json!(1.5),
            json!(true),
            json!({"name": 1}),
            json!({"offset": "8"}),
            json!({"zone": "UTC"}),
        ] {
            assert!(Zone::from_host(&bad, DECEMBER).is_err(), "{bad}");
        }
        assert!(Zone::named("../etc/passwd").is_none());
        assert!(Zone::named("/etc/localtime").is_none());
        // Where the system has zoneinfo files, a name gives the rule; an
        // offset the host sees now overrides a disagreeing file.
        if Zone::named("America/New_York").is_some() {
            let ny = |v| Zone::from_host(&v, DECEMBER).unwrap().unwrap();
            let both = ny(json!({"name": "America/New_York", "offset": -18000}));
            assert_eq!(both.offset_at(JULY), -4 * 3600);
            let stale = ny(json!({"name": "America/New_York", "offset": -14400}));
            assert_eq!(stale.offset_at(JULY), -4 * 3600);
            assert_eq!(stale.offset_at(DECEMBER), -4 * 3600);
            assert_eq!(at(json!("Asia/Shanghai")), Some(28800));
        }
    }

    #[test]
    fn days_begin_at_local_midnight() {
        let utc8 = Zone::fixed(8 * 3600).unwrap();
        // 2026-12-17 15:59:59 UTC is 23:59:59 in UTC+8.
        let before = 1_797_523_199_000;
        assert_eq!(utc8.day(before) + 1, utc8.day(before + 1000));
        assert_eq!(
            utc8.midnight(utc8.day(before + 1000), before),
            before + 1000
        );
        let utc = Zone::fixed(0).unwrap();
        assert_eq!(utc.day(before), utc.day(before + 1000));
    }
}
