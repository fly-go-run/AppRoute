//! The per-target defaults. This is the only file in the shared core that
//! names a `target_os` to choose a value (scripts/check-platform-cfg.sh):
//! a new target is a new `Target` and one more arm below.
use super::{Budget, ModuleBudget, Platform, Resilience};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Macos,
    Ios,
    Android,
    /// The R66S daemon: Linux with the `router` feature.
    Router,
    /// The standalone Linux proxy (`approute-rs`).
    Linux,
}

impl Target {
    pub const ALL: [Target; 5] = [
        Self::Macos,
        Self::Ios,
        Self::Android,
        Self::Router,
        Self::Linux,
    ];

    /// The target this build was compiled for.
    pub const fn current() -> Self {
        if cfg!(target_os = "ios") {
            Self::Ios
        } else if cfg!(target_os = "android") {
            Self::Android
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(all(target_os = "linux", feature = "router")) {
            Self::Router
        } else {
            Self::Linux
        }
    }

    pub const fn key(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Ios => "ios",
            Self::Android => "android",
            Self::Router => "router",
            Self::Linux => "linux",
        }
    }
}

// The values each target ran with before PL1 moved them here; see
// tests/conformance/budget.json, which records them per profile.
const COMMON: Budget = Budget {
    relay_chunk_bytes: 128 * 1024,
    tcp_keepalive_idle_secs: 60,
    url_test_interval_secs: 300,
    fallback_interval_secs: 30,
    probe_timeout: Duration::from_secs(5),
    modules: None,
};

const MODULES: ModuleBudget = ModuleBudget {
    workers: 4,
    fetches: 4,
    fetch_body_bytes: 128 * 1024,
    body_bytes: 512 * 1024,
    heap_bytes: 12 * 1024 * 1024,
};

// Class C: what each target ran with before P4 made these runtime switches
// (tests/conformance/resilience.json). P5 decides them per target.
const STEADY: Resilience = Resilience {
    direct_retry: false,
    servfail_transient: false,
    udp_resend: None,
    syn_hold: None,
};

pub(super) const fn platform(target: Target) -> Platform {
    let budget = match target {
        Target::Macos => Budget {
            modules: Some(MODULES),
            ..COMMON
        },
        // The extension's 50 MiB Jetsam limit: a stalled tunnel write holds a
        // whole relay chunk, and every module runtime its heap.
        Target::Ios => Budget {
            relay_chunk_bytes: 32 * 1024,
            // The host's configured value replaces it at run time.
            tcp_keepalive_idle_secs: 600,
            // Fewer radio wake-ups.
            url_test_interval_secs: 1800,
            fallback_interval_secs: 300,
            modules: Some(ModuleBudget {
                workers: 1,
                fetches: 1,
                body_bytes: 128 * 1024,
                heap_bytes: 4 * 1024 * 1024,
                ..MODULES
            }),
            ..COMMON
        },
        // A manual check on a phone waking its radio.
        Target::Android => Budget {
            probe_timeout: Duration::from_secs(7),
            modules: Some(MODULES),
            ..COMMON
        },
        // These builds leave out the `modules` feature (HTTP modules).
        Target::Router | Target::Linux => COMMON,
    };
    let resilience = match target {
        // Field fixes for a VPN restart racing the first network callback,
        // lossy mobile resolvers and connect bursts at the half-open limit.
        Target::Android => Resilience {
            direct_retry: true,
            servfail_transient: true,
            udp_resend: Some(Duration::from_millis(450)),
            syn_hold: Some(Duration::from_millis(300)),
        },
        // P5 (owner, 2026-12-18; docs/specs/PL1-P5-resilience-defaults.md):
        // the host's DNS updates after a path change interrupt direct
        // lookups in flight, as on Android. syn_hold waits for field data.
        Target::Ios => Resilience {
            direct_retry: true,
            ..STEADY
        },
        Target::Macos | Target::Router | Target::Linux => STEADY,
    };
    Platform {
        target,
        budget,
        resilience,
    }
}
