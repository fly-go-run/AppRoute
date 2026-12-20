//! Process roles are chosen by the operator, never by imported YAML.
use super::config::{address, Config};
use std::{
    env, fs,
    net::Ipv4Addr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

const SHADOW_DNS: u16 = 21053;
const SHADOW_SOCKS: u16 = 21080;
const SHADOW_CTRL: u16 = 29091;

pub(super) struct ShadowDir(pub PathBuf);
impl ShadowDir {
    pub fn create() -> Result<Self, String> {
        // Use a fresh, private directory even when two checks race.
        let mut nonce = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .map_err(|_| "cannot allocate shadow nonce")?;
        let dir = PathBuf::from(format!(
            "/tmp/approuted-shadow-{:032x}",
            u128::from_ne_bytes(nonce)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| "cannot create shadow directory")?;
        Ok(Self(dir))
    }
}
impl Drop for ShadowDir {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            eprintln!(
                "approuted: remove private shadow state at {}",
                self.0.display()
            )
        }
    }
}

fn number(key: &str, default: u32) -> Result<u32, String> {
    let Ok(s) = env::var(key) else {
        return Ok(default);
    };
    let value = if let Some(hex) = s.strip_prefix("0x") {
        u32::from_str_radix(hex, 16)
    } else {
        s.parse()
    };
    value.map_err(|_| format!("invalid {key}"))
}

impl Config {
    pub(super) fn shadow_at(&mut self, dir: &Path) -> Result<(), String> {
        let i = &mut self.inbound;
        let production = [
            i.redir_port,
            i.tproxy_port,
            address(&self.dns.listen)?.port(),
            address(&self.controller.listen)?.port(),
            address(&i.socks_listen).map_or(0, |a| a.port()),
        ];
        if [SHADOW_DNS, SHADOW_SOCKS, SHADOW_CTRL]
            .iter()
            .any(|v| production.contains(v))
        {
            return Err("shadow port overlaps a configured service".into());
        }
        self.shadow = true;
        self.home_dir = dir.to_owned();
        self.dns.listen = format!("127.0.0.1:{SHADOW_DNS}");
        self.controller.listen = format!("127.0.0.1:{SHADOW_CTRL}");
        i.socks_listen = format!("127.0.0.1:{SHADOW_SOCKS}");
        i.redir_port = 0;
        i.tproxy_port = 0;
        Ok(())
    }

    pub(super) fn check_openwrt(&self) -> Result<(), String> {
        let dns = address(&self.dns.listen)?;
        let ctrl = address(&self.controller.listen)?;
        // nft redirects IPv4 and IPv6 LAN queries. dnsmasq and the supervisor
        // separately require 127.0.0.1, so an interface-only bind will not work.
        if !dns.ip().is_unspecified() || !dns.is_ipv6() {
            return Err("OpenWrt requires dual-stack dns.listen (:PORT or [::]:PORT)".into());
        }
        if !(ctrl.ip().is_unspecified() || ctrl.ip() == Ipv4Addr::LOCALHOST) {
            return Err("controller must accept IPv4 loopback probes".into());
        }
        for (key, default, value) in [
            ("APPROUTED_REDIR_PORT", 7894, self.inbound.redir_port as u32),
            (
                "APPROUTED_TPROXY_PORT",
                7893,
                self.inbound.tproxy_port as u32,
            ),
            ("APPROUTED_DNS_PORT", 1053, dns.port() as u32),
            ("APPROUTED_CTRL_PORT", 9091, ctrl.port() as u32),
            ("APPROUTED_FWMARK", 0x50005733, self.inbound.fwmark),
        ] {
            if value == 0 || value != number(key, default)? {
                return Err(format!(
                    "OpenWrt mismatch: {key} (config {value:#x} / {value})"
                ));
            }
        }
        let mark = number("APPROUTED_TPROXY_MARK", 0x50005734)?;
        if mark == 0 || mark == self.inbound.fwmark || mark & 0x00ff0000 != 0 {
            return Err("invalid OpenWrt TPROXY mark".into());
        }
        Ok(())
    }
}
