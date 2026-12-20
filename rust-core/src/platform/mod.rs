//! PL1 (docs/specs/PL1-platform-capabilities.md): what differs between the
//! targets the shared core ships to, as data an instance carries rather than
//! `#[cfg(target_os)]` in the data plane.
//!
//! - `Budget` (class B): resource budgets. Target defaults (`defaults.rs`),
//!   optionally overridden by the host's start JSON (`"platform": {...}`);
//!   fixed for the instance's lifetime, a reload never changes it.
//! - `Resilience` (class C): recovery mechanisms, per-target defaults
//!   (`defaults.rs`), fixed for the instance's lifetime like `Budget`.
//! - `HostCaps` (class D): what the host provides at run time per instance:
//!   outbound socket preparation (interface binding, router mark), how the
//!   system resolver role is asked, and the memory reading TUN admission
//!   uses.
//! - `sys` and `lan_udp` (class A): thin wrappers over real system
//!   differences.
mod defaults;
mod host;
pub(crate) mod lan_udp;
pub(crate) mod sys;

pub use defaults::Target;
pub use host::MemorySource;
pub(crate) use host::{HostCaps, Memory, SocketPrep};
use serde::Deserialize;
use std::time::Duration;

/// Class B: tuning values that differ by target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Relay buffer per worker thread (`relay.rs`).
    pub relay_chunk_bytes: usize,
    /// Idle time before TCP keepalive probes on dialed sockets.
    pub tcp_keepalive_idle_secs: u32,
    /// Default health-check interval of a `url-test` group.
    pub url_test_interval_secs: u64,
    /// Default health-check interval of a `fallback` group.
    pub fallback_interval_secs: u64,
    /// A manual delay test (`Probe::run`).
    pub probe_timeout: Duration,
    /// HTTP modules; `None` for targets built without the `modules` feature.
    pub modules: Option<ModuleBudget>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleBudget {
    /// Concurrent script runs, process-wide (`http_modules::WORK`).
    pub workers: usize,
    /// Concurrent `$httpClient` fetches, process-wide.
    pub fetches: usize,
    /// A fetched response body.
    pub fetch_body_bytes: usize,
    /// A rewritten request or response body.
    pub body_bytes: usize,
    /// The script runtime's heap.
    pub heap_bytes: usize,
}

/// Class C: recovery mechanisms that differ by target. Every one compiles
/// on every target; the instance's `Platform` selects them at run time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resilience {
    /// A direct dial's lookup re-reads the resolver once after a transient
    /// failure, within the same deadline (`dns::retry_direct_lookup`).
    pub direct_retry: bool,
    /// A SERVFAIL answer to a direct dial's lookup is a transient failure
    /// (`WouldBlock`), not a final one.
    pub servfail_transient: bool,
    /// Plain UDP DNS resends an unanswered query once after this delay.
    pub udp_resend: Option<Duration>,
    /// TUN holds header-only SYNs this long while the half-open budget is
    /// full (`tun::SynBacklog`).
    pub syn_hold: Option<Duration>,
}

/// How the system resolver role is asked (`HostCaps::system_dns`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemDns {
    /// The upstream servers the host reports.
    Upstreams,
    /// mDNSResponder scoped to the host's physical interface first (A and
    /// AAAA, `dns/scoped.rs`), the upstreams otherwise. Where there is no
    /// mDNSResponder (`sys::dnssd`) it is `Upstreams`.
    ScopedInterface,
}

/// What an instance runs with. Copied into each `Policy` it compiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Platform {
    pub target: Target,
    pub budget: Budget,
    pub resilience: Resilience,
}

impl Platform {
    pub const fn for_target(target: Target) -> Self {
        defaults::platform(target)
    }

    /// The defaults of the target this build was compiled for.
    pub const fn current() -> Self {
        Self::for_target(Target::current())
    }

    /// Where TUN admission reads memory pressure: iOS also samples the
    /// extension's remaining allowance itself.
    pub const fn memory(&self) -> MemorySource {
        match self.target {
            Target::Ios => MemorySource::Sampled,
            _ => MemorySource::Host,
        }
    }

    /// How the system resolver role is asked: on iOS libresolv inside the
    /// tunnel often lists no server after a Wi-Fi join.
    pub const fn system_dns(&self) -> SystemDns {
        match self.target {
            Target::Ios => SystemDns::ScopedInterface,
            _ => SystemDns::Upstreams,
        }
    }

    /// Applies the host's `"platform"` overrides. Absent fields keep the
    /// target default; every present field is range checked.
    pub(crate) fn with_overrides(mut self, o: &Override) -> Result<Self, String> {
        fn check<T: PartialOrd + Copy>(
            value: Option<T>,
            range: std::ops::RangeInclusive<T>,
            slot: &mut T,
        ) -> Result<(), String> {
            if let Some(v) = value {
                if !range.contains(&v) {
                    return Err("invalid platform override".into());
                }
                *slot = v;
            }
            Ok(())
        }
        let b = &mut self.budget;
        // A relay chunk must hold a whole Shadowsocks payload and its tag.
        check(
            o.relay_chunk_bytes,
            32 << 10..=1 << 20,
            &mut b.relay_chunk_bytes,
        )?;
        check(
            o.tcp_keepalive_idle_secs,
            10..=7200,
            &mut b.tcp_keepalive_idle_secs,
        )?;
        // The range a group's own `interval` accepts.
        check(
            o.url_test_interval_secs,
            5..=86400,
            &mut b.url_test_interval_secs,
        )?;
        check(
            o.fallback_interval_secs,
            5..=86400,
            &mut b.fallback_interval_secs,
        )?;
        let mut probe = b.probe_timeout.as_secs();
        check(o.probe_timeout_secs, 1..=60, &mut probe)?;
        b.probe_timeout = Duration::from_secs(probe);
        let module = [
            o.module_fetch_body_bytes,
            o.module_body_bytes,
            o.module_heap_bytes,
        ];
        match &mut b.modules {
            Some(m) => {
                check(
                    o.module_fetch_body_bytes,
                    16 << 10..=4 << 20,
                    &mut m.fetch_body_bytes,
                )?;
                check(o.module_body_bytes, 16 << 10..=8 << 20, &mut m.body_bytes)?;
                check(o.module_heap_bytes, 1 << 20..=64 << 20, &mut m.heap_bytes)?;
            }
            None if module.iter().any(Option::is_some) => {
                return Err("invalid platform override".into());
            }
            None => {}
        }
        Ok(self)
    }
}

/// The start JSON's optional `"platform"` object. Field names follow
/// tests/conformance/budget.json. Module concurrency is process-wide and
/// cannot be overridden per instance.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Override {
    relay_chunk_bytes: Option<usize>,
    tcp_keepalive_idle_secs: Option<u32>,
    url_test_interval_secs: Option<u64>,
    fallback_interval_secs: Option<u64>,
    probe_timeout_secs: Option<u64>,
    module_fetch_body_bytes: Option<usize>,
    module_body_bytes: Option<usize>,
    module_heap_bytes: Option<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(raw: &str) -> Result<Platform, String> {
        let o: Override = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        Platform::for_target(Target::Ios).with_overrides(&o)
    }

    #[test]
    fn overrides_replace_only_the_fields_they_name() {
        let ios = Platform::for_target(Target::Ios);
        assert_eq!(apply("{}").unwrap(), ios);
        let p =
            apply(r#"{"tcpKeepaliveIdleSecs":300,"probeTimeoutSecs":9,"moduleHeapBytes":8388608}"#)
                .unwrap();
        assert_eq!(p.budget.tcp_keepalive_idle_secs, 300);
        assert_eq!(p.budget.probe_timeout, Duration::from_secs(9));
        assert_eq!(p.budget.modules.unwrap().heap_bytes, 8 << 20);
        assert_eq!(p.budget.modules.unwrap().workers, 1);
        assert_eq!(p.budget.relay_chunk_bytes, ios.budget.relay_chunk_bytes);
    }

    #[test]
    fn overrides_are_validated() {
        for bad in [
            r#"{"relayChunkBytes":1024}"#,
            r#"{"urlTestIntervalSecs":1}"#,
            r#"{"probeTimeoutSecs":0}"#,
            r#"{"moduleWorkers":8}"#,
            r#"{"target":"android"}"#,
        ] {
            assert!(apply(bad).is_err(), "{bad}");
        }
        let o: Override = serde_json::from_str(r#"{"moduleBodyBytes":65536}"#).unwrap();
        assert!(Platform::for_target(Target::Router)
            .with_overrides(&o)
            .is_err());
    }
}
