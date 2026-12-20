//! Use the addresses from the host's physical link when the SDK has no netmon.
use serde::Deserialize;
use std::{net::IpAddr, sync::Mutex};
pub type Addresses = Vec<(IpAddr, u8)>;
static LINK: Mutex<Option<Addresses>> = Mutex::new(None);

#[derive(Deserialize)]
struct Link {
    name: String,
    addresses: Vec<String>,
}
fn valid(ip: IpAddr) -> bool {
    !crate::status::tail(ip)
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && match ip {
            IpAddr::V4(v) => !v.is_broadcast() && !v.is_link_local(),
            IpAddr::V6(v) => !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none(),
        }
}
fn parse(raw: &str) -> Option<Addresses> {
    let link: Link = serde_json::from_str(raw).ok()?;
    if link.name.is_empty() || link.name.starts_with("tun") || link.name.starts_with("utun") {
        return None;
    }
    let mut addrs = Addresses::new();
    for raw in link.addresses.iter().take(64) {
        let Ok(addr) = raw.parse::<ipnet::IpNet>() else {
            continue;
        };
        if valid(addr.addr()) {
            addrs.push((addr.addr(), addr.prefix_len()));
        }
    }
    addrs.sort_unstable();
    addrs.dedup();
    Some(addrs)
}
pub fn update(input: Option<&str>) {
    if let Ok(mut link) = LINK.lock() {
        *link = Some(input.and_then(parse).unwrap_or_default());
    }
}
pub fn snapshot() -> Option<Addresses> {
    if let Some(addrs) = LINK.lock().ok()?.clone() {
        return Some(addrs);
    }
    #[cfg(target_os = "ios")]
    {
        Some(ios_addrs())
    }
    #[cfg(not(target_os = "ios"))]
    {
        None
    }
}

#[cfg(target_os = "ios")]
fn ios_addrs() -> Addresses {
    // Never publish the virtual tunnel interface as a physical endpoint.
    let mut head = std::ptr::null_mut();
    let mut out = Addresses::new();
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut ptr = head;
        while let Some(entry) = ptr.as_ref() {
            ptr = entry.ifa_next;
            if entry.ifa_flags & libc::IFF_UP as u32 == 0 || entry.ifa_name.is_null() {
                continue;
            }
            let name = std::ffi::CStr::from_ptr(entry.ifa_name).to_bytes();
            if !name.starts_with(b"en") && !name.starts_with(b"pdp_ip") {
                continue;
            }
            let Some(addr) = entry.ifa_addr.as_ref() else {
                continue;
            };
            let (ip, bits) = match addr.sa_family as i32 {
                libc::AF_INET => {
                    let a = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                    (IpAddr::from(a.sin_addr.s_addr.to_ne_bytes()), 32)
                }
                libc::AF_INET6 => {
                    let a = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                    (IpAddr::from(a.sin6_addr.s6_addr), 128)
                }
                _ => continue,
            };
            if valid(ip) {
                out.push((ip, bits));
            }
        }
        libc::freeifaddrs(head);
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn excludes_tunnel_and_unroutable_addresses() {
        let result=parse(r#"{"name":"wlan0","mtu":1400,"addresses":["192.168.1.5/24","192.168.1.5/24","100.64.0.1/32","fd7a:115c:a1e0::1/128","::1/128","fe80::1/64","bad","2001:db8::5/64"]}"#).unwrap();
        assert_eq!(
            result,
            vec![
                ("192.168.1.5".parse().unwrap(), 24),
                ("2001:db8::5".parse().unwrap(), 64)
            ]
        );
        assert!(parse(r#"{"name":"tun0","addresses":["10.0.0.1/24"]}"#).is_none());
    }
}
