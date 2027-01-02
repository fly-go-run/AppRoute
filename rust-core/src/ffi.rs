//! The core's half of the C contract, `include/rabbo_rust.h`
//! (docs/specs/ABI1-single-c-contract.md). Signatures use the header's type
//! names, so `scripts/check-abi.py` compares them with it one for one.
use crate::{policy::Flow, Core};
use std::{
    ffi::{c_char, CStr},
    os::fd::IntoRawFd,
    path::{Path, PathBuf},
    ptr,
    sync::Arc,
};

// The header's names for the core's types.
pub(crate) type ArCore = Core;
type ArTun = crate::Tunnel;
type ArAttached = crate::Attached;
type ArProbe = crate::Probe;
type ArSources = Arc<crate::sources::Host>;
type ArTailnetDial = crate::tailnet::Dial;
type ArTailnetDns = crate::tailnet::Dns;
type ArLineProbe = crate::desktop::LineProbe;
type ArOwnerHook = crate::engine::OwnerHook;
type ArEventHook = crate::control::EventHook;

unsafe fn text<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    CStr::from_ptr(p).to_str().ok()
}

/// An option struct that can grow (ABI1): `struct_size` leads, later
/// versions only append, and zero is a valid value of every field.
///
/// # Safety
/// Every field must be valid when all its bytes are zero.
unsafe trait Extensible: Copy {
    /// `sizeof` of each released version, oldest first.
    const SIZES: &'static [usize];
}

/// Reads a host's struct by its `struct_size`: one of the released sizes,
/// or larger when every byte this build does not know is zero. Fields the
/// host's version lacks are zero. None for NULL or any other size.
unsafe fn extensible<T: Extensible>(p: *const T) -> Option<T> {
    if p.is_null() {
        return None;
    }
    let base = p.cast::<u8>();
    let size = base.cast::<u32>().read_unaligned() as usize;
    let known = std::mem::size_of::<T>();
    let valid = if size > known {
        std::slice::from_raw_parts(base.add(known), size - known)
            .iter()
            .all(|&b| b == 0)
    } else {
        T::SIZES.contains(&size)
    };
    if !valid {
        return None;
    }
    let mut out = std::mem::MaybeUninit::<T>::zeroed();
    ptr::copy_nonoverlapping(base, out.as_mut_ptr().cast::<u8>(), size.min(known));
    Some(out.assume_init())
}

const AR_CORE_DESKTOP: u32 = 1;

/// `ArCoreOptions`: how a host starts or reconfigures its core.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct ArCoreOptions {
    struct_size: u32,
    flags: u32,
    home: *const c_char,
    sources: *const ArSources,
    tailnet: u64,
    tailnet_dial: Option<ArTailnetDial>,
    tailnet_dns: Option<ArTailnetDns>,
    line_probe: Option<ArLineProbe>,
}
unsafe impl Extensible for ArCoreOptions {
    const SIZES: &'static [usize] = &[56];
}
impl ArCoreOptions {
    const NONE: Self = Self {
        struct_size: std::mem::size_of::<Self>() as u32,
        flags: 0,
        home: ptr::null(),
        sources: ptr::null(),
        tailnet: 0,
        tailnet_dial: None,
        tailnet_dns: None,
        line_probe: None,
    };
    /// Tailnet 0: none, the callbacks are not read. Otherwise the dialer is
    /// required. None for an invalid combination.
    fn tailnet(&self) -> Option<Tailnet> {
        match (self.tailnet, self.tailnet_dial) {
            (0, _) => Some(None),
            (id, Some(dial)) => Some(Some((id, dial, self.tailnet_dns))),
            _ => None,
        }
    }
}

type Tailnet = Option<(u64, ArTailnetDial, Option<ArTailnetDns>)>;

/// Publishes the tailnet dialer and MagicDNS with the policy they serve.
fn adjust(tailnet: Tailnet) -> impl Fn(&mut crate::policy::Policy) -> Result<(), String> {
    move |policy| {
        if let Some((id, dial, dns)) = tailnet {
            if let Some(dns) = dns {
                Arc::get_mut(&mut policy.dns)
                    .ok_or("shared DNS during setup")?
                    .magic_dns = Some((id, dns));
            }
            policy.tailnet = Some(crate::tailnet::Bridge { id, dial });
        }
        Ok(())
    }
}

#[no_mangle]
unsafe extern "C" fn ar_core_start(
    json: *const c_char,
    options: *const ArCoreOptions,
) -> *mut ArCore {
    crate::ffi_result(ptr::null_mut(), || {
        let options = if options.is_null() {
            Some(ArCoreOptions::NONE)
        } else {
            extensible(options)
        };
        match (text(json), options) {
            (Some(json), Some(o)) => {
                start(json, &o).map_or(ptr::null_mut(), |c| Box::into_raw(Box::new(c)))
            }
            _ => ptr::null_mut(),
        }
    })
}

/// One start for every host. Only the host gives a home, sources or
/// callbacks, never a profile, a subscription or a controller request.
unsafe fn start(json: &str, o: &ArCoreOptions) -> Option<Core> {
    if o.flags & !AR_CORE_DESKTOP != 0 {
        return None;
    }
    let desktop = o.flags & AR_CORE_DESKTOP != 0;
    let tailnet = o.tailnet()?;
    let sources = o.sources.as_ref();
    // A core keeps all it persists in one directory: with sources, theirs.
    let home = match (text(o.home), sources) {
        (None, _) if !o.home.is_null() => return None,
        (None, None) => None,
        (None, Some(host)) => Some(host.store().dir().to_owned()),
        (Some(home), _) => {
            let home = PathBuf::from(home);
            if !home.is_absolute() || sources.is_some_and(|h| h.store().dir() != home) {
                return None;
            }
            Some(home)
        }
    };
    if (desktop && home.is_none()) || (o.line_probe.is_some() && !desktop) {
        return None;
    }
    let adjust = adjust(tailnet);
    let (policy, prepared) = match (sources, &home) {
        (Some(host), _) => {
            let (policy, prepared) = host.prepare(json, &adjust).ok()?;
            (policy, Some(prepared))
        }
        // Renames remembered in the home are followed before groups and
        // chains are built (PL2-M1).
        (None, Some(home)) => {
            let mut policy = crate::store::Store::open(home, None)
                .and_then(|store| {
                    crate::policy::Policy::compile_cold(
                        json,
                        &store,
                        crate::platform::Platform::current(),
                    )
                })
                .ok()?;
            adjust(&mut policy).ok()?;
            (policy, None)
        }
        (None, None) => {
            let mut policy = crate::policy::Policy::compile(json).ok()?;
            adjust(&mut policy).ok()?;
            (policy, None)
        }
    };
    // The Fake-IP journal is read before the core answers any query. An
    // unreadable one is never overwritten: {"op":"persistError"} says so.
    if let (Some(home), Some(pool)) = (&home, &policy.dns.pool) {
        pool.attach(home.join("fakeip.v2"));
        if desktop {
            pool.enable_desktop(home);
        }
    }
    let desktop = desktop.then(|| crate::desktop::Desktop::new(o.line_probe));
    let core = Core::start_policy(policy, desktop).ok()?;
    if let (Some(host), Some(prepared)) = (sources, prepared) {
        // The sources' store keeps the selections and the rule caches.
        host.clone().attach(&core, prepared).ok()?;
    }
    if let Some(home) = &home {
        attach_home(&core, home);
    }
    Some(core)
}

/// Today's traffic (PL2-M2), the rule caches and, unless the sources' store
/// keeps them, the manual selections (PL2-M1), in the host's home.
fn attach_home(core: &Core, home: &Path) {
    crate::traffic::attach(&core.state, core.worker(), home, |ledger| ledger);
    core.attach_rules(home);
    if core.state.selections.get().is_none() {
        if let Ok(store) = crate::store::Store::open(home, None) {
            let _ = core.attach_selections(store);
        }
    }
}

#[no_mangle]
unsafe extern "C" fn ar_core_apply(
    core: *const ArCore,
    json: *const c_char,
    options: *const ArCoreOptions,
) -> i32 {
    crate::ffi_result(-1, || {
        let (Some(core), Some(json)) = (core.as_ref(), text(json)) else {
            return -1;
        };
        let options = if options.is_null() {
            Some(ArCoreOptions::NONE)
        } else {
            extensible(options)
        };
        // Only the tailnet can change on a running core.
        let tailnet = options
            .filter(|o| {
                o.flags == 0 && o.home.is_null() && o.sources.is_null() && o.line_probe.is_none()
            })
            .and_then(|o| o.tailnet());
        match tailnet {
            Some(tailnet) if core.update_with(json, &adjust(tailnet)).is_ok() => 0,
            _ => -1,
        }
    })
}

const AR_FLOW_STRICT: u32 = 1;
const AR_FLOW_DIRECT_RESTORE: u32 = 2;
const AR_FLOW_DNS_BY_QUERY: u32 = 4;

/// `ArFlowOptions`: the identity and hints of one native flow.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct ArFlowOptions {
    struct_size: u32,
    mode: u32,
    process: *const c_char,
    path: *const c_char,
    user: *const c_char,
    token: u64,
    hint_host: *const c_char,
    hint_ip: *const c_char,
    source_port: u16,
    hint_port: u16,
    reserved: u32,
    open_errno: *mut i32,
}
unsafe impl Extensible for ArFlowOptions {
    const SIZES: &'static [usize] = &[64, 72];
}
impl ArFlowOptions {
    /// An anonymous identity in `mode`, without hints.
    #[cfg(test)]
    pub(crate) fn anonymous(mode: u32) -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>() as u32,
            mode,
            process: c"".as_ptr(),
            path: c"".as_ptr(),
            user: c"".as_ptr(),
            token: 0,
            hint_host: ptr::null(),
            hint_ip: ptr::null(),
            source_port: 0,
            hint_port: 0,
            reserved: 0,
            open_errno: ptr::null_mut(),
        }
    }

    // Capture the error from the actual operation. Cleanup, callbacks and
    // Swift string bridging can all overwrite the thread's errno.
    unsafe fn open_failed(&self, error: std::io::Error) -> i32 {
        if let Some(out) = self.open_errno.as_mut() {
            *out = error.raw_os_error().unwrap_or(0);
        }
        -1
    }
}

#[no_mangle]
pub(crate) unsafe extern "C" fn ar_core_open_tcp(
    core: *const ArCore,
    host: *const c_char,
    port: u16,
    options: *const ArFlowOptions,
) -> i32 {
    crate::ffi_result(-1, || {
        let Some(o) = extensible(options) else {
            return -1;
        };
        // The name of a TCP hint is its host.
        if o.reserved != 0 || !o.hint_host.is_null() || o.hint_port != 0 {
            return -1;
        }
        let mode = o.mode;
        if mode > AR_FLOW_DIRECT_RESTORE && !(mode == AR_FLOW_DNS_BY_QUERY && port == 53) {
            return -1;
        }
        let (Some(core), Some(host), Some(process), Some(path), Some(user)) = (
            core.as_ref(),
            text(host),
            text(o.process),
            text(o.path),
            text(o.user),
        ) else {
            return -1;
        };
        core.open(
            Flow {
                udp: false,
                source: None,
                in_port: None,
                kind: "TUNNEL",
                in_name: "native",
                host,
                port,
                process,
                path,
                user,
                strict: mode == AR_FLOW_STRICT,
            },
            mode == AR_FLOW_DIRECT_RESTORE,
            o.token,
            o.source_port,
            text(o.hint_ip).and_then(|ip| ip.parse().ok()),
            mode == AR_FLOW_DNS_BY_QUERY,
        )
        .map_or_else(|e| o.open_failed(e), IntoRawFd::into_raw_fd)
    })
}

#[no_mangle]
pub(crate) unsafe extern "C" fn ar_core_open_udp(
    core: *const ArCore,
    options: *const ArFlowOptions,
) -> i32 {
    crate::ffi_result(-1, || {
        let Some(o) = extensible(options) else {
            return -1;
        };
        let mode = o.mode;
        if o.reserved != 0
            || (mode > AR_FLOW_DIRECT_RESTORE && mode != AR_FLOW_DNS_BY_QUERY)
            || (mode == AR_FLOW_DNS_BY_QUERY
                && core.as_ref().is_none_or(|c| c.state.desktop.is_none()))
        {
            return -1;
        }
        let port = o.hint_port;
        let hint = match (
            text(o.hint_host),
            text(o.hint_ip).and_then(|v| v.parse::<std::net::IpAddr>().ok()),
        ) {
            (Some(name), Some(ip))
                if mode != AR_FLOW_DIRECT_RESTORE
                    && port != 53
                    && crate::wire::validate(name, port).is_ok()
                    && name.parse::<std::net::IpAddr>().is_err() =>
            {
                Some((
                    name.to_owned(),
                    std::net::SocketAddr::new(ip.to_canonical(), port),
                ))
            }
            _ => None,
        };
        let (Some(core), Some(process), Some(path), Some(user)) =
            (core.as_ref(), text(o.process), text(o.path), text(o.user))
        else {
            return -1;
        };
        core.open_udp(
            crate::udp::Identity {
                native: core.state.book.native(o.token, o.source_port),
                process: process.to_owned(),
                path: path.to_owned(),
                user: user.to_owned(),
                direct: mode == AR_FLOW_DIRECT_RESTORE,
                strict: mode == AR_FLOW_STRICT,
            },
            crate::udp::NativeOptions {
                hint,
                by_query: mode == AR_FLOW_DNS_BY_QUERY,
            },
        )
        .map_or_else(|e| o.open_failed(e), IntoRawFd::into_raw_fd)
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_source_cache_only(core: *const ArCore, enabled: bool) {
    crate::ffi_result((), || {
        if let Some(host) = core
            .as_ref()
            .and_then(|c| c.state.sources.get())
            .and_then(|s| s.host())
        {
            host.cache_only(enabled);
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_stop_inspections(core: *const ArCore) {
    crate::ffi_result((), || {
        if let Some(c) = core.as_ref() {
            c.stop_inspections();
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_stop(core: *mut ArCore) {
    crate::ffi_result((), || {
        if !core.is_null() {
            drop(Box::from_raw(core))
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_tun_start(
    core: *const ArCore,
    mtu: u16,
    process: *const c_char,
    path: *const c_char,
    user: *const c_char,
    strict: bool,
) -> *mut ArTun {
    crate::ffi_result(ptr::null_mut(), || {
        let (Some(c), Some(p), Some(path), Some(u)) =
            (core.as_ref(), text(process), text(path), text(user))
        else {
            return ptr::null_mut();
        };
        c.tunnel(mtu as usize, p, path, u, strict)
            .map_or(ptr::null_mut(), |t| Box::into_raw(Box::new(t)))
    })
}

#[no_mangle]
unsafe extern "C" fn ar_tun_inject(tun: *const ArTun, bytes: *const u8, n: usize) -> i32 {
    crate::ffi_result(-1, || {
        let Some(t) = tun.as_ref() else { return -1 };
        if bytes.is_null() || n == 0 || n > 512 * 1024 {
            return -1;
        }
        match t.inject(std::slice::from_raw_parts(bytes, n)) {
            Ok(count) => count as i32,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => 0,
            _ => -1,
        }
    })
}
#[no_mangle]
unsafe extern "C" fn ar_tun_read(tun: *const ArTun, bytes: *mut u8, n: usize, wait_ms: u32) -> i32 {
    crate::ffi_result(-1, || {
        let Some(t) = tun.as_ref() else { return -1 };
        if bytes.is_null() || n == 0 || n > isize::MAX as usize {
            return -1;
        }
        t.read(
            std::slice::from_raw_parts_mut(bytes, n),
            if wait_ms == u32::MAX {
                std::time::Duration::MAX
            } else {
                std::time::Duration::from_millis(wait_ms.into())
            },
        )
        .map_or(-1, |n| n as i32)
    })
}
#[no_mangle]
unsafe extern "C" fn ar_tun_stop(tun: *mut ArTun) {
    crate::ffi_result((), || {
        if !tun.is_null() {
            drop(Box::from_raw(tun))
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_select(
    core: *const ArCore,
    group: *const c_char,
    member: *const c_char,
) -> i32 {
    crate::ffi_result(-1, || {
        let (Some(core), Some(group), Some(member)) = (core.as_ref(), text(group), text(member))
        else {
            return -1;
        };
        if core.select(group, member).is_ok() {
            0
        } else {
            -1
        }
    })
}
#[no_mangle]
unsafe extern "C" fn ar_core_status(
    core: *const ArCore,
    out: *mut c_char,
    capacity: usize,
) -> usize {
    crate::ffi_result(0, || {
        let Some(data) = core.as_ref().and_then(|c| c.status().ok()) else {
            return 0;
        };
        if !out.is_null() && capacity > data.len() {
            std::ptr::copy_nonoverlapping(data.as_ptr(), out.cast::<u8>(), data.len());
            out.add(data.len()).write(0);
        }
        data.len() + 1
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_tun_pressure(core: *const ArCore, level: u8) {
    crate::ffi_result((), || {
        if let Some(c) = core.as_ref() {
            c.tunnel_pressure(level);
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_tun_cancel(tun: *const ArTun) {
    crate::ffi_result((), || {
        if let Some(t) = tun.as_ref() {
            t.cancel()
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_tun_attach_fd(
    core: *const ArCore,
    fd: i32,
    mtu: u16,
    process: *const c_char,
    user: *const c_char,
    strict: bool,
) -> *mut ArAttached {
    crate::ffi_result(ptr::null_mut(), || {
        let (Some(c), Some(p), Some(u)) = (core.as_ref(), text(process), text(user)) else {
            return ptr::null_mut();
        };
        if fd < 0 || libc::fcntl(fd, libc::F_GETFD) < 0 {
            return ptr::null_mut();
        }
        c.attach_fd(
            std::os::fd::BorrowedFd::borrow_raw(fd),
            mtu as usize,
            p,
            u,
            strict,
        )
        .map_or(ptr::null_mut(), |t| Box::into_raw(Box::new(t)))
    })
}

#[no_mangle]
unsafe extern "C" fn ar_tun_active(t: *const ArAttached) -> bool {
    crate::ffi_result(false, || t.as_ref().is_some_and(crate::Attached::active))
}

#[no_mangle]
unsafe extern "C" fn ar_tun_detach(t: *mut ArAttached) {
    crate::ffi_result((), || {
        if !t.is_null() {
            drop(Box::from_raw(t))
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_set_owner(core: *const ArCore, hook: Option<ArOwnerHook>) -> i32 {
    crate::ffi_result(-1, || {
        if core
            .as_ref()
            .is_some_and(|c| c.set_owner_hook(hook).is_ok())
        {
            0
        } else {
            -1
        }
    })
}

// Validate the actual mobile policy without opening sockets or scheduling probes.
#[no_mangle]
unsafe extern "C" fn ar_core_check_sources(json: *const c_char, skipped: *mut usize) -> i32 {
    crate::ffi_result(-1, || {
        let Some(json) = text(json) else { return -1 };
        // What the core would fill in from its sources is not here yet.
        let Ok(json) = crate::sources::without_sources(json) else {
            return -1;
        };
        let policy = match crate::policy::Policy::compile(&json) {
            Ok(policy) => policy,
            Err(e) if e == crate::import::NO_USABLE_NODE => return -2,
            Err(_) => return -1,
        };
        if let Some(out) = skipped.as_mut() {
            *out = policy.skipped_nodes;
        }
        policy.nodes.len() as i32
    })
}

#[no_mangle]
unsafe extern "C" fn ar_string_free(value: *mut c_char) {
    crate::ffi_result((), || {
        if !value.is_null() {
            use zeroize::Zeroize;
            std::ffi::CString::from_raw(value)
                .into_bytes_with_nul()
                .zeroize()
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_clear_cache(core: *const ArCore, network_changed: bool) {
    crate::ffi_result((), || {
        if let Some(c) = core.as_ref() {
            c.clear_cache(network_changed)
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_fake_ip_claim(core: *const ArCore, ip: u32) -> i32 {
    crate::ffi_result(-1, || {
        let Some(core) = core.as_ref() else { return -1 };
        let Ok(policy) = core.state.policy.try_read() else {
            return -1;
        };
        let Some(pool) = &policy.dns.pool else {
            return -1;
        };
        i32::from(pool.claims(ip.into()))
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_local_dns(
    core: *const ArCore,
    query: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> usize {
    crate::ffi_result(0, || {
        let Some(c) = core.as_ref() else {
            return 0;
        };
        if query.is_null() || out.is_null() || !(12..=16384).contains(&len) {
            return 0;
        }
        let Ok(Some(answer)) = c.local_dns(std::slice::from_raw_parts(query, len)) else {
            return 0;
        };
        if answer.len() > cap {
            return 0;
        }
        ptr::copy_nonoverlapping(answer.as_ptr(), out, answer.len());
        answer.len()
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_handoff_preview(
    core: *const ArCore,
    host: *const c_char,
    ip: *const c_char,
    port: u16,
    process: *const c_char,
    path: *const c_char,
    user: *const c_char,
    udp: bool,
) -> *mut c_char {
    crate::ffi_result(ptr::null_mut(), || {
        let report = (|| {
            let (host, ip) = (text(host)?, text(ip)?);
            let addr = if ip.is_empty() {
                None
            } else {
                Some(ip.parse().ok()?)
            };
            core.as_ref()?.handoff_preview(
                Flow {
                    host: if host.is_empty() { ip } else { host },
                    port,
                    process: text(process)?,
                    path: text(path)?,
                    user: text(user)?,
                    udp,
                    strict: false,
                    source: None,
                    in_port: None,
                    kind: "TUNNEL",
                    in_name: "native",
                },
                if host.is_empty() { None } else { addr },
            )
        })();
        report
            .and_then(|s| std::ffi::CString::new(s).ok())
            .map_or(ptr::null_mut(), std::ffi::CString::into_raw)
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_preview(
    core: *const ArCore,
    host: *const c_char,
    port: u16,
    process: *const c_char,
    path: *const c_char,
    user: *const c_char,
    udp: bool,
    strict: bool,
    resolve: bool,
) -> *mut c_char {
    crate::ffi_result(ptr::null_mut(), || {
        let (Some(c), Some(host), Some(process), Some(path), Some(user)) = (
            core.as_ref(),
            text(host),
            text(process),
            text(path),
            text(user),
        ) else {
            return ptr::null_mut();
        };
        c.preview(
            Flow {
                host,
                port,
                process,
                path,
                user,
                udp,
                strict,
                source: None,
                in_port: None,
                kind: "TUNNEL",
                in_name: "native",
            },
            resolve,
        )
        .and_then(|s| std::ffi::CString::new(s).ok())
        .map_or(ptr::null_mut(), std::ffi::CString::into_raw)
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_probe(core: *const ArCore, name: *const c_char) -> *mut ArProbe {
    crate::ffi_result(ptr::null_mut(), || {
        let (Some(c), Some(name)) = (core.as_ref(), text(name)) else {
            return ptr::null_mut();
        };
        c.probe(name)
            .map_or(ptr::null_mut(), |p| Box::into_raw(Box::new(p)))
    })
}
#[no_mangle]
unsafe extern "C" fn ar_link_probe(link: *const c_char) -> *mut ArProbe {
    crate::ffi_result(ptr::null_mut(), || {
        text(link)
            .and_then(crate::Probe::from_link)
            .map_or(ptr::null_mut(), |p| Box::into_raw(Box::new(p)))
    })
}
#[no_mangle]
unsafe extern "C" fn ar_probe_run_and_free(probe: *mut ArProbe) -> i32 {
    crate::ffi_result(-5, || {
        use std::io::ErrorKind;
        if probe.is_null() {
            return -1;
        }
        match Box::from_raw(probe).run("https://www.gstatic.com/generate_204") {
            Ok(ms) => ms.min(i32::MAX as u64) as i32,
            Err(e) => match e.kind() {
                ErrorKind::TimedOut => -2,
                ErrorKind::ConnectionRefused => -3,
                ErrorKind::InvalidData | ErrorKind::UnexpectedEof => -4,
                _ => -5,
            },
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_document(
    op: *const c_char,
    doc: *const c_char,
    raw: *const c_char,
    pass: *const c_char,
    extra: *const c_char,
    version: *const c_char,
) -> *mut c_char {
    crate::ffi_result(ptr::null_mut(), || {
        let call = || {
            crate::document::run(
                text(op)?,
                text(doc)?,
                text(raw)?,
                text(pass)?,
                text(extra)?,
                text(version)?,
            )
        };
        call()
            .and_then(|s| std::ffi::CString::new(s).ok())
            .map_or(ptr::null_mut(), std::ffi::CString::into_raw)
    })
}

// Only the host's private editor can request a credential-bearing proxy.
#[no_mangle]
unsafe extern "C" fn ar_subscription_node(core: *const ArCore, name: *const c_char) -> *mut c_char {
    crate::ffi_result(ptr::null_mut(), || {
        let read = || {
            core.as_ref()?
                .state
                .sources
                .get()?
                .manager()
                .subscription_node(text(name)?)
        };
        read()
            .and_then(|s| std::ffi::CString::new(s).ok())
            .map_or(ptr::null_mut(), std::ffi::CString::into_raw)
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_control(core: *const ArCore, input: *const c_char) -> *mut c_char {
    crate::ffi_result(ptr::null_mut(), || {
        let (Some(core), Some(input)) = (core.as_ref(), text(input)) else {
            return ptr::null_mut();
        };
        core.control(input)
            .ok()
            .and_then(|s| std::ffi::CString::new(s).ok())
            .map_or(ptr::null_mut(), std::ffi::CString::into_raw)
    })
}

// Never hold Android's lifecycle monitor during a script's network wait.
// The receiver owns no pointer to the core and disconnects on worker shutdown.
#[cfg(feature = "modules")]
type ArWebReply = std::sync::mpsc::Receiver<String>;

#[cfg(feature = "modules")]
#[no_mangle]
unsafe extern "C" fn ar_module_web_begin(
    core: *const ArCore,
    input: *const c_char,
) -> *mut ArWebReply {
    crate::ffi_result(ptr::null_mut(), || {
        let (Some(core), Some(input)) = (core.as_ref(), text(input)) else {
            return ptr::null_mut();
        };
        if input.len() > 65536 {
            return ptr::null_mut();
        }
        let Ok(req) = serde_json::from_str::<serde_json::Value>(input) else {
            return ptr::null_mut();
        };
        let Some(id) = req["id"].as_u64() else {
            return ptr::null_mut();
        };
        let Some(engine) = core
            .state
            .policy
            .read()
            .ok()
            .and_then(|p| p.http_modules.clone())
        else {
            return ptr::null_mut();
        };
        let state = core.state.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        core.worker().spawn(async move {
            if let Some(value) = engine.web_request(&state, id as usize, req).await {
                let _ = tx.send(value.to_string());
            }
        });
        Box::into_raw(Box::new(rx))
    })
}

#[cfg(feature = "modules")]
#[no_mangle]
unsafe extern "C" fn ar_module_web_finish(reply: *mut ArWebReply) -> *mut c_char {
    crate::ffi_result(ptr::null_mut(), || {
        if reply.is_null() {
            return ptr::null_mut();
        }
        Box::from_raw(reply)
            .recv_timeout(std::time::Duration::from_secs(9))
            .ok()
            .and_then(|v| std::ffi::CString::new(v).ok())
            .map_or(ptr::null_mut(), std::ffi::CString::into_raw)
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_listen(core: *const ArCore, port: u16, secret: *const c_char) -> u16 {
    crate::ffi_result(0, || {
        let (Some(c), Some(key)) = (core.as_ref(), text(secret)) else {
            return 0;
        };
        c.listen(port, key).unwrap_or_default()
    })
}

#[no_mangle]
unsafe extern "C" fn ar_core_events(
    core: *const ArCore,
    generation: u64,
    callback: Option<ArEventHook>,
) {
    crate::ffi_result((), || {
        if let Some(c) = core.as_ref() {
            if let Ok(mut hook) = c.state.book.hook.lock() {
                *hook = callback.map(|cb| (generation, cb));
                c.state
                    .book
                    .enabled
                    .store(callback.is_some(), std::sync::atomic::Ordering::Relaxed);
            }
        }
    })
}
/// PL2-M3: the host's subscription and rule sources, owned by the core. The
/// host gives its private directory and, on Android, the 32-byte key that
/// seals subscription bodies (it stays in memory only); NULL key: plain.
/// Never accept the directory from a profile or a controller request.
#[no_mangle]
unsafe extern "C" fn ar_sources_open(
    dir: *const c_char,
    key: *const u8,
    key_len: usize,
) -> *mut ArSources {
    open_sources(dir, key, key_len, false)
}

#[no_mangle]
unsafe extern "C" fn ar_sources_open_temporary(
    dir: *const c_char,
    key: *const u8,
    key_len: usize,
) -> *mut ArSources {
    if key.is_null() || key_len != 32 {
        return ptr::null_mut();
    }
    open_sources(dir, key, key_len, true)
}

unsafe fn open_sources(
    dir: *const c_char,
    key: *const u8,
    key_len: usize,
    temporary: bool,
) -> *mut ArSources {
    crate::ffi_result(ptr::null_mut(), || {
        let Some(dir) = text(dir)
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
        else {
            return ptr::null_mut();
        };
        let key = (!key.is_null()).then(|| std::slice::from_raw_parts(key, key_len));
        // The host may have made the directory: its entry is synced before
        // anything it migrates into it lets the host delete an older copy.
        crate::sources::Store::open(dir, key)
            .ok()
            .filter(|store| store.settle().is_ok())
            .and_then(|store| {
                if temporary {
                    store.temporary().ok()
                } else {
                    Some(store)
                }
            })
            .map(|store| {
                Box::into_raw(Box::new(std::sync::Arc::new(crate::sources::Host::new(
                    store,
                ))))
            })
            .unwrap_or(ptr::null_mut())
    })
}

#[no_mangle]
unsafe extern "C" fn ar_sources_cancel_start(sources: *const ArSources) {
    crate::ffi_result((), || {
        if let Some(host) = sources.as_ref() {
            host.cancel_start();
        }
    })
}

#[no_mangle]
unsafe extern "C" fn ar_sources_free(sources: *mut ArSources) {
    crate::ffi_result((), || {
        if !sources.is_null() {
            drop(Box::from_raw(sources));
        }
    })
}

/// The host committed a document without any source, so no core runs on
/// it: removes the subscription and rule caches and the source state in
/// `dir`, nothing else (manual choices, traffic, the Fake-IP journal).
/// Answers 0, or -1 on error.
#[no_mangle]
unsafe extern "C" fn ar_sources_clear(dir: *const c_char) -> i32 {
    crate::ffi_result(-1, || {
        let Some(dir) = text(dir)
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
        else {
            return -1;
        };
        crate::sources::Store::open(dir, None)
            .and_then(crate::sources::Manager::clear)
            .map_or(-1, |()| 0)
    })
}

/// One-time, read-only import of the host's older cache (src/sources/store.rs
/// `Host::import`). Answers how many entries were written, -1 on error.
#[no_mangle]
unsafe extern "C" fn ar_sources_import(sources: *const ArSources, json: *const c_char) -> i32 {
    crate::ffi_result(-1, || {
        let (Some(host), Some(json)) = (sources.as_ref(), text(json)) else {
            return -1;
        };
        host.import(json)
            .map_or(-1, |n| i32::try_from(n).unwrap_or(i32::MAX))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    // The same offsets are pinned in C by tests/abi.c (LP64).
    #[test]
    fn option_structs_keep_their_c_layout() {
        assert_eq!(size_of::<ArCoreOptions>(), 56);
        assert_eq!(
            [
                offset_of!(ArCoreOptions, flags),
                offset_of!(ArCoreOptions, home),
                offset_of!(ArCoreOptions, sources),
                offset_of!(ArCoreOptions, tailnet),
                offset_of!(ArCoreOptions, tailnet_dial),
                offset_of!(ArCoreOptions, tailnet_dns),
                offset_of!(ArCoreOptions, line_probe),
            ],
            [4, 8, 16, 24, 32, 40, 48]
        );
        assert_eq!(size_of::<ArFlowOptions>(), 72);
        assert_eq!(
            [
                offset_of!(ArFlowOptions, mode),
                offset_of!(ArFlowOptions, process),
                offset_of!(ArFlowOptions, path),
                offset_of!(ArFlowOptions, user),
                offset_of!(ArFlowOptions, token),
                offset_of!(ArFlowOptions, hint_host),
                offset_of!(ArFlowOptions, hint_ip),
                offset_of!(ArFlowOptions, source_port),
                offset_of!(ArFlowOptions, hint_port),
                offset_of!(ArFlowOptions, reserved),
                offset_of!(ArFlowOptions, open_errno),
            ],
            [4, 8, 16, 24, 32, 40, 48, 56, 58, 60, 64]
        );
        assert_eq!(
            ArCoreOptions::SIZES.last(),
            Some(&size_of::<ArCoreOptions>())
        );
        assert_eq!(
            ArFlowOptions::SIZES.last(),
            Some(&size_of::<ArFlowOptions>())
        );
    }

    // A newer host's struct is read when the fields this build lacks are
    // zero; any other size is refused.
    #[test]
    fn struct_size_rule() {
        #[repr(C)]
        struct Newer {
            options: ArCoreOptions,
            added: u64,
        }
        let mut newer = Newer {
            options: ArCoreOptions {
                struct_size: size_of::<Newer>() as u32,
                flags: AR_CORE_DESKTOP,
                ..ArCoreOptions::NONE
            },
            added: 0,
        };
        let read = |n: &Newer| unsafe { extensible(&n.options) };
        assert_eq!(read(&newer).map(|o| o.flags), Some(AR_CORE_DESKTOP));
        newer.added = 1;
        assert!(read(&newer).is_none());
        for size in [0, 4, 48, 55] {
            let o = ArCoreOptions {
                struct_size: size,
                ..ArCoreOptions::NONE
            };
            assert!(unsafe { extensible(&o) }.is_none(), "{size}");
        }
        assert!(unsafe { extensible::<ArCoreOptions>(ptr::null()) }.is_none());
    }

    extern "C" fn dial(_: u64, _: *const c_char, _: u16, _: i32) -> i32 {
        -1
    }
    extern "C" fn line(_: u32, _: u16, _: u8, _: *mut u8, _: i32) -> i32 {
        -1
    }

    #[test]
    fn options_are_checked_at_the_boundary() {
        let json = c"{\"version\":1,\"rules\":\"MATCH,DIRECT\"}";
        let start = |o: ArCoreOptions| unsafe {
            let c = ar_core_start(json.as_ptr(), &o);
            let ok = !c.is_null();
            ar_core_stop(c);
            ok
        };
        let none = ArCoreOptions::NONE;
        assert!(start(none));
        assert!(!start(ArCoreOptions { flags: 2, ..none }), "unknown flag");
        assert!(
            !start(ArCoreOptions {
                flags: AR_CORE_DESKTOP,
                ..none
            }),
            "desktop without home"
        );
        assert!(!start(ArCoreOptions {
            home: c"relative".as_ptr(),
            ..none
        }));
        assert!(
            !start(ArCoreOptions {
                line_probe: Some(line),
                ..none
            }),
            "line without desktop"
        );
        assert!(
            !start(ArCoreOptions { tailnet: 7, ..none }),
            "tailnet without dialer"
        );
        assert!(
            start(ArCoreOptions {
                tailnet_dial: Some(dial),
                ..none
            }),
            "tailnet 0 ignores it"
        );
        assert!(start(ArCoreOptions {
            tailnet: 7,
            tailnet_dial: Some(dial),
            ..none
        }));

        let core = Core::start(r#"{"version":1,"rules":"MATCH,DIRECT"}"#).unwrap();
        let apply = |o: Option<ArCoreOptions>| unsafe {
            ar_core_apply(
                &core,
                json.as_ptr(),
                o.as_ref().map_or(ptr::null(), ptr::from_ref),
            )
        };
        assert_eq!(apply(None), 0);
        assert_eq!(apply(Some(none)), 0);
        let tailnet = ArCoreOptions {
            tailnet: 7,
            tailnet_dial: Some(dial),
            ..none
        };
        assert_eq!(apply(Some(tailnet)), 0);
        assert_eq!(
            core.state.policy.read().unwrap().tailnet.map(|b| b.id),
            Some(7)
        );
        assert_eq!(
            apply(Some(ArCoreOptions {
                home: c"/tmp".as_ptr(),
                ..tailnet
            })),
            -1
        );
        assert_eq!(
            apply(Some(ArCoreOptions {
                flags: AR_CORE_DESKTOP,
                ..tailnet
            })),
            -1
        );
        assert_eq!(apply(Some(ArCoreOptions { tailnet: 7, ..none })), -1);
        assert_eq!(apply(None), 0);
        assert!(core.state.policy.read().unwrap().tailnet.is_none());

        let flow = |o: ArFlowOptions| unsafe {
            let fd = ar_core_open_tcp(&core, c"127.0.0.1".as_ptr(), 9, &o);
            if fd >= 0 {
                libc::close(fd);
            }
            fd >= 0
        };
        let rules = ArFlowOptions::anonymous(0);
        assert!(flow(rules));
        assert!(flow(ArFlowOptions {
            struct_size: 64,
            ..rules
        }));
        assert!(!flow(ArFlowOptions {
            reserved: 1,
            ..rules
        }));
        assert!(
            !flow(ArFlowOptions {
                hint_port: 9,
                ..rules
            }),
            "TCP hint port"
        );
        assert!(!flow(ArFlowOptions {
            hint_host: c"a.test".as_ptr(),
            ..rules
        }));
        assert!(!flow(ArFlowOptions {
            process: ptr::null(),
            ..rules
        }));
        assert!(!flow(ArFlowOptions::anonymous(3)));
        assert!(
            !flow(ArFlowOptions::anonymous(4)),
            "by query only on port 53"
        );
        assert_eq!(
            unsafe { ar_core_open_udp(&core, &ArFlowOptions::anonymous(4)) },
            -1
        );
        assert_eq!(
            unsafe { ar_core_open_tcp(&core, c"127.0.0.1".as_ptr(), 9, ptr::null()) },
            -1
        );
    }

    #[test]
    fn desktop_pool_switch_keeps_live_tcp_udp_and_cached_names() {
        use std::{
            io::{Read, Write},
            net::{TcpListener, UdpSocket},
            os::{
                fd::FromRawFd,
                unix::net::{UnixDatagram, UnixStream},
            },
            time::Duration,
        };
        let home = std::env::temp_dir().join(format!("rabbo-coexist-{}", std::process::id()));
        std::fs::create_dir(&home).unwrap();
        let path = std::ffi::CString::new(home.to_str().unwrap()).unwrap();
        let options = ArCoreOptions {
            flags: AR_CORE_DESKTOP,
            home: path.as_ptr(),
            ..ArCoreOptions::NONE
        };
        let config = r#"{"version":1,"rules":"DOMAIN,echo.test,DIRECT\nMATCH,REJECT","dns":{"desktopDNS":true,"fakeIpRange":"198.18.0.1/16","hosts":{"echo.test":"127.0.0.1"}}}"#;
        let core = unsafe { start(config, &options) }.unwrap();
        let dns = core.state.resolver().unwrap();
        let pool = dns.pool.as_ref().unwrap();
        let original = pool.issue("echo.test").unwrap();
        let flow = ArFlowOptions::anonymous(0);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let fd = unsafe { ar_core_open_tcp(&core, c"198.18.0.4".as_ptr(), port, &flow) };
        assert!(fd >= 0);
        let mut tcp = unsafe { UnixStream::from_raw_fd(fd) };
        let mut ready = libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(&listener),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut ready, 1, 3000) }, 1);
        let mut peer = listener.accept().unwrap().0;
        let limit = Some(Duration::from_secs(3));
        peer.set_read_timeout(limit).unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(limit).unwrap();
        let fd = unsafe { ar_core_open_udp(&core, &flow) };
        assert!(fd >= 0);
        let udp = unsafe { UnixDatagram::from_raw_fd(fd) };
        udp.set_read_timeout(limit).unwrap();
        let mut packet = crate::wire::encode("198.18.0.4", server.local_addr().unwrap().port());
        packet.push(42);
        let mut source = None;
        let mut buf = [0; 64];
        for mask in [0, 1, 3, 2, 0] {
            let request = serde_json::json!({"op":"splitZones","zones":[],
                "occupiedFakePools":mask, "systemResolvers":if mask==1 {vec!["198.18.0.4"]} else {vec![]}});
            core.control(&request.to_string()).unwrap();
            assert_eq!(
                pool.issue("echo.test").map(|ip| ip.octets()[1]),
                match mask {
                    3 => None,
                    1 => Some(19),
                    _ => Some(18),
                }
            );
            assert_eq!(pool.restore(original).as_deref(), Some("echo.test"));
            tcp.write_all(&[mask]).unwrap();
            peer.read_exact(&mut buf[..1]).unwrap();
            assert_eq!(buf[0], mask);
            udp.send(&packet).unwrap();
            let (n, addr) = server.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], &[42]);
            assert_eq!(
                addr,
                *source.get_or_insert(addr),
                "UDP association replaced"
            );
            server.send_to(&[42], addr).unwrap();
            let n = udp.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], packet.as_slice());
        }
        udp.send(&[0]).unwrap();
        drop(core);
        let restarted = unsafe { start(config, &options) }.unwrap();
        let dns = restarted.state.resolver().unwrap();
        for ip in ["198.18.0.4", "198.19.0.4"] {
            assert_eq!(dns.restore(ip).unwrap().as_deref(), Some("echo.test"));
        }
        drop(restarted);
        std::fs::remove_dir_all(home).unwrap();
    }

    // A home keeps the Fake-IP journal, today's traffic, the rule caches and
    // the manual selections; a desktop core keeps its line probe.
    #[test]
    fn a_home_is_attached_at_start() {
        let home = std::env::temp_dir().join(format!("rabbo-abi-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let path = std::ffi::CString::new(home.to_str().unwrap()).unwrap();
        let json = c"{\"version\":1,\"rules\":\"MATCH,DIRECT\",\"dns\":{\"fakeIpRange\":\"198.18.0.1/16\"}}";
        for flags in [0, AR_CORE_DESKTOP] {
            let o = ArCoreOptions {
                flags,
                home: path.as_ptr(),
                line_probe: (flags != 0).then_some(line as ArLineProbe),
                ..ArCoreOptions::NONE
            };
            let core = unsafe { Box::from_raw(ar_core_start(json.as_ptr(), &o)) };
            assert!(home.join("fakeip.v2").is_file());
            assert_eq!(core.control(r#"{"op":"persistError"}"#).unwrap(), "false");
            assert!(core.state.traffic.get().is_some());
            assert!(core.state.selections.get().is_some());
            assert_eq!(core.state.rule_home.get(), Some(&home));
            assert_eq!(
                core.state.desktop.as_ref().map(|d| d.line.is_some()),
                (flags != 0).then_some(true)
            );
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn cancelling_inspections_wakes_active_and_queued_requests() {
        let c = Core::start(r#"{"version":1,"rules":"MATCH,REJECT"}"#).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                c.inspect(async {
                    tx.send(()).unwrap();
                    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                })
            });
            rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
            unsafe { ar_core_stop_inspections(&c) };
            assert!(worker.join().unwrap().is_none());
            assert!(c.inspect(async { true }).is_none());
        });
    }
}
