//! AppRoute's Tailscale backend: the Ar* functions of rust-core/include/approute_rust.h on tailscale-rs.
//! No C pointer is retained across the call. Sessions own an isolated runtime.
#![allow(clippy::missing_safety_doc)]
// Every Ar* entry point and the session owner thread catch panics, so a
// failure inside the tailnet surfaces as an error to the host. That needs
// unwinding: with panic=abort any worker panic would end the host process.
#[cfg(panic = "abort")]
compile_error!("approute-tailnet requires panic=unwind");
#[cfg(test)]
mod cipher_tests;
mod config;
#[cfg(target_os = "macos")]
mod line;
mod lock;
mod network;
mod node;
mod ports;
mod status;

#[cfg(feature = "bundle")]
pub use approute_rust;

use config::Settings;
use node::{Command, View};
use std::{
    ffi::{CStr, CString, c_char},
    net::SocketAddr,
    os::fd::IntoRawFd,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError, RwLock, mpsc as sync},
    thread,
    time::Duration,
};
use tokio::sync::mpsc;

struct Session {
    id: u64,
    host: String,
    home: PathBuf,
    view: View,
    cmd: mpsc::Sender<Command>,
    network: Arc<tokio::sync::Notify>,
    stop: tokio::sync::oneshot::Sender<()>,
    worker: thread::JoinHandle<()>,
}
static LIFECYCLE: Mutex<()> = Mutex::new(());
static ACTIVE: Mutex<Option<Session>> = Mutex::new(None);

fn boundary<T: Default>(run: impl FnOnce() -> Option<T>) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
        .ok()
        .flatten()
        .unwrap_or_default()
}
unsafe fn string<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}
fn lookup(id: u64) -> Option<(View, mpsc::Sender<Command>)> {
    let state = ACTIVE.lock().ok()?;
    let s = state.as_ref().filter(|s| s.id == id)?;
    Some((s.view.clone(), s.cmd.clone()))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ArTsCheck(raw: *const c_char) -> i32 {
    boundary(|| Settings::parse(unsafe { string(raw) }?).map(|_| 1))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ArTsConfigure(id: u64, dir: *const c_char, raw: *const c_char) -> i32 {
    boundary(|| {
        let home = PathBuf::from(unsafe { string(dir) }?);
        if !home.is_absolute() || id == 0 {
            return None;
        }
        let cfg = Settings::parse(unsafe { string(raw) }?)?;
        let _guard = LIFECYCLE.lock().ok()?;
        let mut active = ACTIVE.lock().ok()?;
        // A failed owner drops its command receiver. Reap it before
        // deciding whether an active session prevents a fresh configure.
        if active.as_ref().is_some_and(|s| s.cmd.is_closed()) {
            let stale = active.take()?;
            drop(active);
            let _ = stale.worker.join();
            active = ACTIVE.lock().ok()?;
        }
        if let Some(s) = active.as_ref() {
            if s.id != id || s.home != home || s.host != cfg.hostname {
                return None;
            }
            s.cmd.try_send(Command::Forwards(cfg.forwards)).ok()?;
            return Some(1);
        }
        #[cfg(feature = "bundle")]
        approute_rust::init_tls();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("ar-tailnet")
            .enable_all()
            .build()
            .ok()?;
        let (cmd, rx) = mpsc::channel(128);
        let network = Arc::new(tokio::sync::Notify::new());
        let changed = network.clone();
        let view = Arc::new(RwLock::new(status::Snapshot::default()));
        view.write().ok()?.reset("starting");
        let host = cfg.hostname.clone();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let state = view.clone();
        let root = home.clone();
        let worker = thread::Builder::new()
            .name("ar-ts-owner".into())
            .spawn(move || {
                let run = node::run(root, cfg, state.clone(), rx, stopped, changed);
                let run = std::panic::AssertUnwindSafe(|| runtime.block_on(run));
                if std::panic::catch_unwind(run).is_err() {
                    // Report a failed node instead of a status frozen at the panic.
                    state
                        .write()
                        .unwrap_or_else(PoisonError::into_inner)
                        .reset("stopped");
                    state.clear_poison();
                }
                runtime.shutdown_timeout(Duration::from_millis(500));
            })
            .ok()?;
        *active = Some(Session {
            id,
            host,
            home,
            view,
            cmd,
            network,
            stop,
            worker,
        });
        Some(1)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn ArTsStop(id: u64) {
    boundary(|| {
        let _guard = LIFECYCLE.lock().ok()?;
        let mut state = ACTIVE.lock().ok()?;
        if state.as_ref()?.id != id {
            return None;
        }
        let s = state.take()?;
        drop(state);
        let _ = s.stop.send(());
        drop(s.cmd);
        let _ = s.worker.join();
        Some(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn ArTsStatus(id: u64, full: i32) -> *mut c_char {
    boundary(|| {
        let (view, _) = lookup(id)?;
        let value = view.read().ok()?.status(full != 0);
        Some(CString::new(value.to_string()).ok()?.into_raw())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ArTsFree(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ArTsAction(id: u64, action: i32) -> i32 {
    boundary(|| {
        let (_, cmd) = lookup(id)?;
        match action {
            1 => cmd.try_send(Command::Login).ok()?,
            2 => {
                let (tx, rx) = sync::sync_channel(1);
                cmd.try_send(Command::Logout(tx)).ok()?;
                if !rx.recv_timeout(Duration::from_secs(9)).ok()? {
                    return None;
                }
            }
            3 => cmd.try_send(Command::Reconnect).ok()?,
            _ => return None,
        };
        Some(1)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn ArTsNetwork(id: u64, asleep: i32) {
    boundary(|| {
        let active = ACTIVE.lock().ok()?;
        let s = active.as_ref().filter(|s| s.id == id)?;
        let (view, network) = (s.view.clone(), s.network.clone());
        drop(active);
        set_sleeping(&view, &network, asleep != 0)
    })
}

// A single coalescing permit, independent of the bounded dial queue. The
// owner always reconciles listeners against the latest published state.
fn set_sleeping(view: &View, changed: &tokio::sync::Notify, sleeping: bool) -> Option<()> {
    let mut state = view.write().ok()?;
    if state.sleeping != sleeping {
        state.sleeping = sleeping;
        if sleeping {
            state.listeners.values_mut().for_each(|on| *on = false);
        }
        changed.notify_one();
    }
    Some(())
}

#[cfg(test)]
#[tokio::test]
async fn sleep_and_wake_coalesce_even_before_the_owner_runs() {
    let view = View::default();
    let changed = tokio::sync::Notify::new();
    view.write().unwrap().listeners.insert(9999, true);
    for _ in 0..256 {
        set_sleeping(&view, &changed, true).unwrap();
        set_sleeping(&view, &changed, false).unwrap();
    }
    tokio::time::timeout(Duration::from_secs(1), changed.notified())
        .await
        .unwrap();
    assert!(!view.read().unwrap().sleeping);
    assert!(!view.read().unwrap().listeners[&9999]);
    set_sleeping(&view, &changed, false).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), changed.notified())
            .await
            .is_err()
    );
}
#[unsafe(no_mangle)]
pub extern "C" fn ArTsRebind(id: u64) {
    boundary(|| lookup(id)?.1.try_send(Command::Rebind).ok())
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ArTsAndroidLink(link: *const c_char) {
    boundary(|| {
        network::update(unsafe { string(link) });
        Some(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ArTsDNS(id: u64, q: *const u8, n: i32, out: *mut u8, cap: i32) -> i32 {
    let value: Option<i32> = boundary(|| {
        if q.is_null() || out.is_null() || !(12..=16384).contains(&n) || cap <= 0 {
            return None;
        }
        let (view, cmd) = lookup(id)?;
        let input = unsafe { std::slice::from_raw_parts(q, n as usize) };
        let (reply, route) = {
            let state = view.read().ok()?;
            (
                state.dns(input).ok()?,
                !state.routes.is_empty() && state.resolver(input).is_some(),
            )
        };
        let reply = if route {
            // Rebuild the question without forwarding EDNS/client metadata.
            let request = simple_dns::Packet::parse(input).ok()?;
            let mut clean = simple_dns::Packet::new_query(request.id());
            clean.questions = request.questions;
            clean.set_flags(simple_dns::PacketFlag::RECURSION_DESIRED);
            let (tx, rx) = sync::sync_channel(1);
            cmd.try_send(Command::Resolve(clean.build_bytes_vec().ok()?, tx))
                .ok()?;
            Some(rx.recv_timeout(Duration::from_millis(1600)).ok()?)
        } else {
            reply
        };
        let Some(bytes) = reply else {
            return Some(Some(0));
        };
        if bytes.len() > cap as usize {
            return None;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
        Some(Some(bytes.len() as i32))
    });
    value.unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ArTsDial(id: u64, host: *const c_char, port: u16, udp: i32) -> i32 {
    let value: Option<i32> = boundary(|| {
        let ip = unsafe { string(host) }?
            .parse::<std::net::IpAddr>()
            .ok()?
            .to_canonical();
        if port == 0 || !status::tail(ip) {
            return None;
        }
        let (view, cmd) = lookup(id)?;
        if !view.read().ok()?.tags.contains_key(&ip) {
            return None;
        }
        let (tx, rx) = sync::sync_channel(1);
        cmd.try_send(Command::Dial(SocketAddr::new(ip, port), udp != 0, tx))
            .ok()?;
        Some(Some(
            rx.recv_timeout(Duration::from_secs(9)).ok()?.into_raw_fd(),
        ))
    });
    value.unwrap_or(-1)
}

#[cfg(test)]
mod endpoint_tests {
    use std::collections::{BTreeSet, HashSet};
    use ts_transport::{DynEndpoint, Endpoint, EndpointStorage};

    #[derive(Debug, Clone, Copy, Hash, Eq, PartialEq, Ord, PartialOrd)]
    struct Alternate(u16);

    impl Endpoint for Alternate {
        fn ty(&self) -> &str {
            "udp" // Same label, different concrete address type.
        }

        fn ep_clone(&self) -> EndpointStorage {
            ts_transport::smallbox::smallbox![*self]
        }
    }

    #[test]
    fn endpoint_equality_tracks_order_and_hash_keys() {
        let a = DynEndpoint::udp("127.0.0.1:80".parse().unwrap());
        let b = DynEndpoint::udp("127.0.0.1:81".parse().unwrap());
        let other = DynEndpoint::from(Alternate(80));
        let keys = [a.clone(), a, b, other.clone(), other];
        for x in &keys {
            for y in &keys {
                assert_eq!(x == y, x.cmp(y).is_eq());
                assert_eq!(x == y, y == x);
            }
        }
        assert_eq!(keys.iter().collect::<HashSet<_>>().len(), 3);
        assert_eq!(keys.iter().collect::<BTreeSet<_>>().len(), 3);
    }
}
